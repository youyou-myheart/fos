package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

const (
	// DefaultChunkSize is the plaintext chunk size (64 KiB) for streaming
	// AES-256-GCM encryption. Fixed chunk size enables O(1) random-access
	// S3 Range decryption without decrypting the entire object.
	DefaultChunkSize = 64 * 1024
	gcmNonceSize     = 12
	gcmTagSize       = 16
	chunkOverhead    = gcmNonceSize + gcmTagSize

	AlgoAES256 = "AES256"
	AlgoAWSKMS = "aws:kms"
)

var (
	ErrInvalidKey     = errors.New("invalid encryption key (must be 32 bytes / AES-256)")
	ErrKeyMD5Mismatch = errors.New("SSE-C customer key MD5 mismatch")
	ErrKeyRequired    = errors.New("SSE-C customer key required to decrypt object")
	ErrKMSKeyNotFound = errors.New("KMS key not found")
	ErrDecryptFailed  = errors.New("decryption authentication failed")
)

// EncryptionMeta is persisted in fos-meta ObjectMeta for encrypted objects.
type EncryptionMeta struct {
	Algorithm  string `json:"algorithm,omitempty"`   // "AES256" (SSE-S3/SSE-C) | "aws:kms" (SSE-KMS)
	Mode       string `json:"mode,omitempty"`        // "SSE-S3" | "SSE-C" | "SSE-KMS"
	KMSKeyID   string `json:"kms_key_id,omitempty"`  // KMS key alias/ID for SSE-KMS
	WrappedDEK string `json:"wrapped_dek,omitempty"` // Base64 AES-GCM wrapped 32-byte DEK
	KeyMD5     string `json:"key_md5,omitempty"`     // Base64 MD5 of customer key (SSE-C)
	ChunkSize  int    `json:"chunk_size,omitempty"`  // Plaintext chunk size in bytes
	PlainSize  int64  `json:"plain_size,omitempty"`  // Original plaintext object size
}

// KeyManager manages SSE-S3 master key and SSE-KMS named keys (envelope encryption).
type KeyManager struct {
	mu        sync.RWMutex
	masterKey []byte
	kmsKeys   map[string][]byte
}

func NewKeyManager() *KeyManager {
	mk := deriveKey(os.Getenv("FOS_SSE_MASTER_KEY"), "fos-default-sse-s3-master-key-v1")
	km := &KeyManager{
		masterKey: mk,
		kmsKeys:   make(map[string][]byte),
	}
	km.kmsKeys["alias/fos-default"] = deriveKey(os.Getenv("FOS_KMS_DEFAULT_KEY"), "fos-default-kms-key-v1")
	return km
}

func deriveKey(secret, fallback string) []byte {
	if secret == "" {
		secret = fallback
	}
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// PutKMSKey registers or rotates a named 256-bit KMS key (KEK).
func (k *KeyManager) PutKMSKey(keyID string, rawKey []byte) error {
	if keyID == "" {
		return errors.New("kms key id required")
	}
	var kek []byte
	if len(rawKey) == 32 {
		kek = append([]byte(nil), rawKey...)
	} else if len(rawKey) == 0 {
		kek = make([]byte, 32)
		if _, err := rand.Read(kek); err != nil {
			return err
		}
	} else {
		sum := sha256.Sum256(rawKey)
		kek = sum[:]
	}
	k.mu.Lock()
	k.kmsKeys[keyID] = kek
	k.mu.Unlock()
	return nil
}

func (k *KeyManager) getKEK(mode, kmsKeyID string, customerKey []byte) ([]byte, string, error) {
	switch mode {
	case "SSE-S3":
		k.mu.RLock()
		defer k.mu.RUnlock()
		return k.masterKey, "", nil
	case "SSE-KMS":
		if kmsKeyID == "" {
			kmsKeyID = "alias/fos-default"
		}
		k.mu.RLock()
		kek, ok := k.kmsKeys[kmsKeyID]
		k.mu.RUnlock()
		if !ok {
			return nil, "", fmt.Errorf("%w: %s", ErrKMSKeyNotFound, kmsKeyID)
		}
		return kek, kmsKeyID, nil
	case "SSE-C":
		if len(customerKey) != 32 {
			return nil, "", ErrInvalidKey
		}
		return customerKey, "", nil
	default:
		return nil, "", fmt.Errorf("unsupported SSE mode %q", mode)
	}
}

// ParseCustomerKey decodes and validates SSE-C base64 key + optional MD5 header.
func ParseCustomerKey(keyB64, md5B64 string) ([]byte, string, error) {
	raw, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil || len(raw) != 32 {
		return nil, "", ErrInvalidKey
	}
	sum := md5.Sum(raw)
	actualMD5 := base64.StdEncoding.EncodeToString(sum[:])
	if md5B64 != "" && md5B64 != actualMD5 {
		return nil, "", ErrKeyMD5Mismatch
	}
	return raw, actualMD5, nil
}

func wrapDEK(kek, dek []byte) (string, error) {
	blk, err := aes.NewCipher(kek)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcmNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, dek, []byte("fos-dek-wrap-v1"))
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func unwrapDEK(kek []byte, wrappedB64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(wrappedB64)
	if err != nil || len(raw) < gcmNonceSize+gcmTagSize+32 {
		return nil, ErrDecryptFailed
	}
	blk, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	dek, err := gcm.Open(nil, raw[:gcmNonceSize], raw[gcmNonceSize:], []byte("fos-dek-wrap-v1"))
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return dek, nil
}

// PrepareEncryption generates a random 256-bit DEK and returns the wrapped EncryptionMeta + raw DEK.
func (k *KeyManager) PrepareEncryption(mode, kmsKeyID string, customerKey []byte) (EncryptionMeta, []byte, error) {
	kek, resolvedKMS, err := k.getKEK(mode, kmsKeyID, customerKey)
	if err != nil {
		return EncryptionMeta{}, nil, err
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return EncryptionMeta{}, nil, err
	}
	wrapped, err := wrapDEK(kek, dek)
	if err != nil {
		return EncryptionMeta{}, nil, err
	}
	algo := AlgoAES256
	if mode == "SSE-KMS" {
		algo = AlgoAWSKMS
	}
	var keyMD5 string
	if mode == "SSE-C" {
		sum := md5.Sum(customerKey)
		keyMD5 = base64.StdEncoding.EncodeToString(sum[:])
	}
	return EncryptionMeta{
		Algorithm:  algo,
		Mode:       mode,
		KMSKeyID:   resolvedKMS,
		WrappedDEK: wrapped,
		KeyMD5:     keyMD5,
		ChunkSize:  DefaultChunkSize,
	}, dek, nil
}

// ResolveDEK unwraps the object's DEK using SSE-S3 / SSE-KMS / SSE-C.
func (k *KeyManager) ResolveDEK(meta EncryptionMeta, customerKey []byte) ([]byte, error) {
	if meta.Mode == "SSE-C" {
		if len(customerKey) != 32 {
			return nil, ErrKeyRequired
		}
		sum := md5.Sum(customerKey)
		if meta.KeyMD5 != "" && base64.StdEncoding.EncodeToString(sum[:]) != meta.KeyMD5 {
			return nil, ErrKeyMD5Mismatch
		}
	}
	kek, _, err := k.getKEK(meta.Mode, meta.KMSKeyID, customerKey)
	if err != nil {
		return nil, err
	}
	return unwrapDEK(kek, meta.WrappedDEK)
}

func chunkAAD(chunkIndex uint64) []byte {
	var aad [8]byte
	binary.BigEndian.PutUint64(aad[:], chunkIndex)
	return aad[:]
}

// EncryptStream reads plaintext from src and returns encrypted chunked ciphertext bytes
// along with plaintext byte count. Each plaintext chunk of size chunkSize produces
// (len(plain) + 28) ciphertext bytes: [12-byte nonce || ciphertext || 16-byte GCM tag].
func EncryptStream(src io.Reader, dek []byte, chunkSize int) ([]byte, int64, error) {
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	blk, err := aes.NewCipher(dek)
	if err != nil {
		return nil, 0, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, 0, err
	}
	var out bytes.Buffer
	buf := make([]byte, chunkSize)
	var plainTotal int64
	var idx uint64
	for {
		n, rerr := io.ReadFull(src, buf)
		if n > 0 {
			nonce := make([]byte, gcmNonceSize)
			if _, err := rand.Read(nonce); err != nil {
				return nil, 0, err
			}
			sealed := gcm.Seal(nil, nonce, buf[:n], chunkAAD(idx))
			out.Write(nonce)
			out.Write(sealed)
			plainTotal += int64(n)
			idx++
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			return nil, 0, rerr
		}
	}
	return out.Bytes(), plainTotal, nil
}

// CipherRangeForPlainRange maps a plaintext byte range [plainStart, plainEnd] (inclusive)
// to the exact ciphertext byte range [cipherOffset, cipherLen) plus the starting chunk index
// and plaintext trim offset within the first decrypted chunk.
func CipherRangeForPlainRange(plainStart, plainEnd, plainTotal int64, chunkSize int) (cipherOffset, cipherLen int64, startChunk uint64, trimStart int64) {
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	cs := int64(chunkSize)
	encChunk := cs + chunkOverhead
	firstChunk := plainStart / cs
	lastChunk := plainEnd / cs
	cipherOffset = firstChunk * encChunk

	// Compute ciphertext length covering [firstChunk, lastChunk].
	totalChunks := (plainTotal + cs - 1) / cs
	if totalChunks == 0 {
		return 0, 0, 0, 0
	}
	if lastChunk >= totalChunks {
		lastChunk = totalChunks - 1
	}
	fullChunks := lastChunk - firstChunk
	cipherLen = fullChunks * encChunk
	lastPlainLen := cs
	if lastChunk == totalChunks-1 {
		rem := plainTotal % cs
		if rem != 0 {
			lastPlainLen = rem
		}
	}
	cipherLen += lastPlainLen + chunkOverhead
	return cipherOffset, cipherLen, uint64(firstChunk), plainStart - firstChunk*cs
}

// DecryptChunks decrypts one or more contiguous encrypted chunks starting at startChunk,
// then slices [trimStart : trimStart+wantLen] from the decrypted plaintext.
func DecryptChunks(ciphertext, dek []byte, chunkSize int, startChunk uint64, trimStart, wantLen int64) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, nil
	}
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	blk, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	encChunk := chunkSize + chunkOverhead
	var plain bytes.Buffer
	idx := startChunk
	for off := 0; off < len(ciphertext); {
		end := off + encChunk
		if end > len(ciphertext) {
			end = len(ciphertext)
		}
		frame := ciphertext[off:end]
		if len(frame) < chunkOverhead {
			return nil, ErrDecryptFailed
		}
		pt, err := gcm.Open(nil, frame[:gcmNonceSize], frame[gcmNonceSize:], chunkAAD(idx))
		if err != nil {
			return nil, ErrDecryptFailed
		}
		plain.Write(pt)
		off = end
		idx++
	}
	res := plain.Bytes()
	if trimStart < 0 || trimStart > int64(len(res)) {
		return nil, ErrDecryptFailed
	}
	res = res[trimStart:]
	if wantLen >= 0 && wantLen < int64(len(res)) {
		res = res[:wantLen]
	}
	return res, nil
}
