package protocol

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

const (
	StreamRoleControl byte = 1
	StreamRoleData    byte = 2

	OpPullManifest byte = 10
	OpPushManifest byte = 11
	OpRequestChunk byte = 12
	OpChunkData    byte = 13
	OpChunkAck     byte = 14
	OpListFiles    byte = 15
	OpPushChunk    byte = 16
	OpPushFinalize byte = 17
	OpError        byte = 255

	MaxControlMsgBytes = 4 * 1024 * 1024
	MaxChunkFrameBytes = 64 * 1024 * 1024
)

type PullManifestReq struct {
	RemotePath string `json:"remote_path"`
	ChunkSize  int64  `json:"chunk_size"`
	SessionID  string `json:"session_id"`
}

type ManifestResp struct {
	TransferID string `json:"transfer_id"` // 32 hex chars (16 bytes)
	SaltHex    string `json:"salt_hex"`    // 32 hex chars (16 bytes)
	FileSize   int64  `json:"file_size"`
	ChunkSize  int64  `json:"chunk_size"`
	NumChunks  uint32 `json:"num_chunks"`
	FileSHA256 string `json:"file_sha256"`
	Error      string `json:"error,omitempty"`
}

type PushManifestReq struct {
	RemotePath string `json:"remote_path"`
	TransferID string `json:"transfer_id"`
	SaltHex    string `json:"salt_hex"`
	FileSize   int64  `json:"file_size"`
	ChunkSize  int64  `json:"chunk_size"`
	NumChunks  uint32 `json:"num_chunks"`
	FileSHA256 string `json:"file_sha256"`
	Cipher     string `json:"cipher,omitempty"`
	ZstdLevel  int    `json:"zstd_level,omitempty"`
}

type PushManifestResp struct {
	HaveChunks []uint32 `json:"have_chunks"`
	Error      string   `json:"error,omitempty"`
}

type PushChunkHeader struct {
	TransferID string `json:"transfer_id"`
	ChunkIndex uint32 `json:"chunk_index"`
}

type PushFinalizeReq struct {
	TransferID string `json:"transfer_id"`
}

type PushFinalizeResp struct {
	OK         bool   `json:"ok"`
	FileSHA256 string `json:"file_sha256,omitempty"`
	Error      string `json:"error,omitempty"`
}

type ListFilesReq struct {
	Dir       string   `json:"dir"`
	Recursive bool     `json:"recursive"`
	Suffixes  []string `json:"suffixes,omitempty"`
}

type RemoteFileInfo struct {
	Path        string `json:"path"`
	Size        int64  `json:"size"`
	ModTimeUnix int64  `json:"mod_time_unix"`
}

type ListFilesResp struct {
	Files []RemoteFileInfo `json:"files"`
	Error string           `json:"error,omitempty"`
}

type ChunkRequest struct {
	RemotePath string `json:"remote_path"`
	TransferID string `json:"transfer_id"`
	SaltHex    string `json:"salt_hex"`
	ChunkSize  int64  `json:"chunk_size"`
	ChunkIndex uint32 `json:"chunk_index"`
	ZstdLevel  int    `json:"zstd_level"`
	EnableZstd bool   `json:"enable_zstd"`
	Cipher     string `json:"cipher,omitempty"`
}

type ChunkAck struct {
	ChunkIndex uint32 `json:"chunk_index"`
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
}

type ChunkFrame struct {
	ChunkIndex uint32
	RawLen     uint32
	Flags      byte
	PlainHash  [32]byte
	Ciphertext []byte
}

func WriteJSONFrame(w io.Writer, op byte, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > MaxControlMsgBytes {
		return fmt.Errorf("control message too large: %d", len(b))
	}
	var hdr [5]byte
	hdr[0] = op
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func ReadJSONFrame(r io.Reader, dst any) (byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, err
	}
	op := hdr[0]
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n > MaxControlMsgBytes {
		return op, fmt.Errorf("control message exceeds limit: %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return op, err
	}
	if dst != nil {
		if err := json.Unmarshal(buf, dst); err != nil {
			return op, err
		}
	}
	return op, nil
}

// WriteChunkFrame writes:
// [1B op][4B chunkIndex][4B rawLen][1B flags][32B plainSHA256][4B ctLen][ctBytes]
func WriteChunkFrame(w io.Writer, f *ChunkFrame) error {
	if len(f.Ciphertext) > MaxChunkFrameBytes {
		return fmt.Errorf("chunk frame too large: %d", len(f.Ciphertext))
	}
	var hdr [46]byte
	hdr[0] = OpChunkData
	binary.BigEndian.PutUint32(hdr[1:5], f.ChunkIndex)
	binary.BigEndian.PutUint32(hdr[5:9], f.RawLen)
	hdr[9] = f.Flags
	copy(hdr[10:42], f.PlainHash[:])
	binary.BigEndian.PutUint32(hdr[42:46], uint32(len(f.Ciphertext)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(f.Ciphertext)
	return err
}

func ReadChunkFrame(r io.Reader) (*ChunkFrame, error) {
	var hdr [46]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] == OpError {
		return nil, fmt.Errorf("remote peer sent error frame")
	}
	if hdr[0] != OpChunkData {
		return nil, fmt.Errorf("unexpected chunk frame op: %d", hdr[0])
	}
	ctLen := binary.BigEndian.Uint32(hdr[42:46])
	if ctLen > MaxChunkFrameBytes {
		return nil, fmt.Errorf("chunk ciphertext exceeds limit: %d", ctLen)
	}
	ct := make([]byte, ctLen)
	if _, err := io.ReadFull(r, ct); err != nil {
		return nil, err
	}
	f := &ChunkFrame{
		ChunkIndex: binary.BigEndian.Uint32(hdr[1:5]),
		RawLen:     binary.BigEndian.Uint32(hdr[5:9]),
		Flags:      hdr[9],
		Ciphertext: ct,
	}
	copy(f.PlainHash[:], hdr[10:42])
	return f, nil
}
