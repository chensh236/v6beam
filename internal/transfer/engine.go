package transfer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"v6beam/internal/crypto"
	"v6beam/internal/protocol"
	"v6beam/internal/transport"
)

const (
	DefaultChunkSize = 4 * 1024 * 1024 // 4 MiB
	MinChunkSize     = 64 * 1024       // 64 KiB
	MaxChunkSize     = 16 * 1024 * 1024
	pushIdleTTL      = 10 * time.Minute
)

// ResumeState tracks verified chunks on disk for crash-safe resumption.
type ResumeState struct {
	TransferID string            `json:"transfer_id"`
	FileSize   int64             `json:"file_size"`
	ChunkSize  int64             `json:"chunk_size"`
	NumChunks  uint32            `json:"num_chunks"`
	FileSHA256 string            `json:"file_sha256"`
	Done       map[uint32]string `json:"done"` // chunkIndex -> sha256 hex
}

// TransferStats summarizes a completed transfer.
type TransferStats struct {
	Mode           string  `json:"mode"`
	Transport      string  `json:"transport"`
	Streams        int     `json:"streams"`
	ChunkSize      int64   `json:"chunk_size"`
	FileSize       int64   `json:"file_size"`
	WireBytes      int64   `json:"wire_bytes"`
	ChunksTotal    uint32  `json:"chunks_total"`
	ChunksResumed  uint32  `json:"chunks_resumed"`
	ChunksSent     uint32  `json:"chunks_sent"`
	DurationSec    float64 `json:"duration_sec"`
	ThroughputMBps float64 `json:"throughput_mbps"`
	FileSHA256     string  `json:"file_sha256"`
}

// SyncStats summarizes an incremental directory sync operation.
type SyncStats struct {
	Transport      string           `json:"transport"`
	Addr           string           `json:"addr"`
	UsedFallback   bool             `json:"used_fallback"`
	FilesListed    int              `json:"files_listed"`
	FilesSynced    int              `json:"files_synced"`
	FilesSkipped   int              `json:"files_skipped"`
	TotalBytes     int64            `json:"total_bytes"`
	DurationSec    float64          `json:"duration_sec"`
	ThroughputMBps float64          `json:"throughput_mbps"`
	Items          []*TransferStats `json:"items,omitempty"`
}

// Server serves authenticated pull, list, and optional push requests from RootDir.
type Server struct {
	RootDir   string
	PSK       []byte
	AllowPush bool

	mu        sync.Mutex
	hashCache map[string]cachedFileMeta
	pushMu    sync.Mutex
	pushState map[string]*activePush
}

type cachedFileMeta struct {
	size    int64
	modTime int64
	sha256  string
}

type activePush struct {
	mu         sync.Mutex
	destPath   string
	partPath   string
	metaPath   string
	state      *ResumeState
	file       *os.File
	salt       []byte
	cipher     string
	zstdLvl    int
	tid        [16]byte
	lastActive time.Time
}

func (ap *activePush) closeFileLocked() {
	if ap.file != nil {
		_ = ap.file.Close()
		ap.file = nil
	}
}

func NewServer(rootDir string, psk []byte, allowPush bool) *Server {
	return &Server{
		RootDir:   filepath.Clean(rootDir),
		PSK:       psk,
		AllowPush: allowPush,
		hashCache: make(map[string]cachedFileMeta),
		pushState: make(map[string]*activePush),
	}
}

// Close releases any open file handles held by incomplete push sessions.
func (s *Server) Close() {
	s.pushMu.Lock()
	defer s.pushMu.Unlock()
	for k, ap := range s.pushState {
		ap.mu.Lock()
		ap.closeFileLocked()
		ap.mu.Unlock()
		delete(s.pushState, k)
	}
}

func hasDotDotSegment(rel string) bool {
	norm := strings.ReplaceAll(rel, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func (s *Server) safePath(rel string) (string, error) {
	if hasDotDotSegment(rel) {
		return "", fmt.Errorf("path traversal rejected: %q", rel)
	}
	cleaned := filepath.Clean("/" + rel)
	trimmed := strings.TrimPrefix(cleaned, "/")
	if trimmed == "" || strings.HasPrefix(trimmed, "..") {
		return "", fmt.Errorf("invalid remote path: %q", rel)
	}
	full := filepath.Join(s.RootDir, trimmed)
	absRoot, err := filepath.Abs(s.RootDir)
	if err != nil {
		return "", err
	}
	absFull, err := filepath.Abs(full)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(absFull, absRoot+string(os.PathSeparator)) {
		return "", fmt.Errorf("path escapes root: %q", rel)
	}
	return absFull, nil
}

func (s *Server) safeDir(rel string) (string, error) {
	if hasDotDotSegment(rel) {
		return "", fmt.Errorf("path traversal rejected: %q", rel)
	}
	absRoot, err := filepath.Abs(s.RootDir)
	if err != nil {
		return "", err
	}
	rel = strings.TrimSpace(rel)
	if rel == "" || rel == "." || rel == "/" {
		return absRoot, nil
	}
	cleaned := filepath.Clean("/" + rel)
	trimmed := strings.TrimPrefix(cleaned, "/")
	if trimmed == "" {
		return absRoot, nil
	}
	if strings.HasPrefix(trimmed, "..") {
		return "", fmt.Errorf("invalid remote dir: %q", rel)
	}
	absFull, err := filepath.Abs(filepath.Join(absRoot, trimmed))
	if err != nil {
		return "", err
	}
	if absFull != absRoot && !strings.HasPrefix(absFull, absRoot+string(os.PathSeparator)) {
		return "", fmt.Errorf("dir escapes root: %q", rel)
	}
	return absFull, nil
}

func (s *Server) fileHash(fullPath string) (int64, string, error) {
	st, err := os.Stat(fullPath)
	if err != nil {
		return 0, "", err
	}
	if st.IsDir() {
		return 0, "", fmt.Errorf("target is a directory")
	}
	s.mu.Lock()
	if c, ok := s.hashCache[fullPath]; ok && c.size == st.Size() && c.modTime == st.ModTime().UnixNano() {
		s.mu.Unlock()
		return c.size, c.sha256, nil
	}
	s.mu.Unlock()

	h, err := computeFileSHA256(fullPath)
	if err != nil {
		return 0, "", err
	}
	s.mu.Lock()
	s.hashCache[fullPath] = cachedFileMeta{
		size:    st.Size(),
		modTime: st.ModTime().UnixNano(),
		sha256:  h,
	}
	s.mu.Unlock()
	return st.Size(), h, nil
}

// HandleStream processes framed control and data operations on a single stream.
func (s *Server) HandleStream(ctx context.Context, stream io.ReadWriteCloser) {
	defer stream.Close()

	// Per-stream cached codec & open file for chunk pull/push hot paths
	var (
		cachedCodecKey string
		cachedCodec    *crypto.ChunkCodec
		cachedPath     string
		cachedFile     *os.File
	)
	defer func() {
		if cachedCodec != nil {
			cachedCodec.Close()
		}
		if cachedFile != nil {
			_ = cachedFile.Close()
		}
	}()

	for {
		var rawHdr [5]byte
		if _, err := io.ReadFull(stream, rawHdr[:]); err != nil {
			return
		}
		op := rawHdr[0]
		length := uint32(rawHdr[1])<<24 | uint32(rawHdr[2])<<16 | uint32(rawHdr[3])<<8 | uint32(rawHdr[4])
		if length > protocol.MaxControlMsgBytes && op != protocol.OpChunkData {
			return
		}

		switch op {
		case protocol.OpPullManifest:
			payload := make([]byte, length)
			if _, err := io.ReadFull(stream, payload); err != nil {
				return
			}
			var req protocol.PullManifestReq
			if err := json.Unmarshal(payload, &req); err != nil {
				return
			}
			resp := s.handlePullManifest(&req)
			if err := protocol.WriteJSONFrame(stream, protocol.OpPullManifest, resp); err != nil {
				return
			}

		case protocol.OpListFiles:
			payload := make([]byte, length)
			if _, err := io.ReadFull(stream, payload); err != nil {
				return
			}
			var req protocol.ListFilesReq
			if err := json.Unmarshal(payload, &req); err != nil {
				return
			}
			resp := s.handleListFiles(&req)
			if err := protocol.WriteJSONFrame(stream, protocol.OpListFiles, resp); err != nil {
				return
			}

		case protocol.OpRequestChunk:
			payload := make([]byte, length)
			if _, err := io.ReadFull(stream, payload); err != nil {
				return
			}
			var req protocol.ChunkRequest
			if err := json.Unmarshal(payload, &req); err != nil {
				return
			}
			if req.ChunkSize < MinChunkSize || req.ChunkSize > MaxChunkSize {
				_ = protocol.WriteJSONFrame(stream, protocol.OpError, map[string]string{"error": "invalid chunk size"})
				return
			}
			fullPath, err := s.safePath(req.RemotePath)
			if err != nil {
				_ = protocol.WriteJSONFrame(stream, protocol.OpError, map[string]string{"error": err.Error()})
				return
			}
			if cachedPath != fullPath {
				if cachedFile != nil {
					_ = cachedFile.Close()
				}
				f, err := os.Open(fullPath)
				if err != nil {
					_ = protocol.WriteJSONFrame(stream, protocol.OpError, map[string]string{"error": err.Error()})
					return
				}
				cachedFile = f
				cachedPath = fullPath
			}
			codecKey := req.SaltHex + ":" + req.Cipher
			if cachedCodecKey != codecKey {
				salt, err := hex.DecodeString(req.SaltHex)
				if err != nil {
					return
				}
				if cachedCodec != nil {
					cachedCodec.Close()
				}
				codec, err := crypto.NewChunkCodecWithCipher(s.PSK, salt, req.ZstdLevel, req.Cipher)
				if err != nil {
					return
				}
				cachedCodec = codec
				cachedCodecKey = codecKey
			}
			tidBytes, err := hex.DecodeString(req.TransferID)
			if err != nil || len(tidBytes) != 16 {
				return
			}
			var tid [16]byte
			copy(tid[:], tidBytes)

			offset := int64(req.ChunkIndex) * req.ChunkSize
			buf := make([]byte, req.ChunkSize)
			n, err := cachedFile.ReadAt(buf, offset)
			if err != nil && !errors.Is(err, io.EOF) {
				return
			}
			plain := buf[:n]
			plainHash := sha256.Sum256(plain)
			ct, flags, err := cachedCodec.Seal(tid, req.ChunkIndex, plain, req.EnableZstd)
			if err != nil {
				return
			}
			frame := &protocol.ChunkFrame{
				ChunkIndex: req.ChunkIndex,
				RawLen:     uint32(len(plain)),
				Flags:      flags,
				PlainHash:  plainHash,
				Ciphertext: ct,
			}
			if err := protocol.WriteChunkFrame(stream, frame); err != nil {
				return
			}

		case protocol.OpPushManifest:
			payload := make([]byte, length)
			if _, err := io.ReadFull(stream, payload); err != nil {
				return
			}
			var req protocol.PushManifestReq
			if err := json.Unmarshal(payload, &req); err != nil {
				return
			}
			resp := s.handlePushManifest(&req)
			if err := protocol.WriteJSONFrame(stream, protocol.OpPushManifest, resp); err != nil {
				return
			}

		case protocol.OpPushChunk:
			payload := make([]byte, length)
			if _, err := io.ReadFull(stream, payload); err != nil {
				return
			}
			var hdr protocol.PushChunkHeader
			if err := json.Unmarshal(payload, &hdr); err != nil {
				return
			}
			frame, err := protocol.ReadChunkFrame(stream)
			if err != nil {
				return
			}
			ack := s.handlePushChunk(&hdr, frame, &cachedCodecKey, &cachedCodec)
			if err := protocol.WriteJSONFrame(stream, protocol.OpChunkAck, ack); err != nil {
				return
			}

		case protocol.OpPushFinalize:
			payload := make([]byte, length)
			if _, err := io.ReadFull(stream, payload); err != nil {
				return
			}
			var req protocol.PushFinalizeReq
			if err := json.Unmarshal(payload, &req); err != nil {
				return
			}
			resp := s.handlePushFinalize(&req)
			if err := protocol.WriteJSONFrame(stream, protocol.OpPushFinalize, resp); err != nil {
				return
			}

		default:
			return
		}
	}
}

func (s *Server) handleListFiles(req *protocol.ListFilesReq) *protocol.ListFilesResp {
	targetDir, err := s.safeDir(req.Dir)
	if err != nil {
		return &protocol.ListFilesResp{Error: err.Error()}
	}
	absRoot, err := filepath.Abs(s.RootDir)
	if err != nil {
		return &protocol.ListFilesResp{Error: err.Error()}
	}
	matchSuffix := func(name string) bool {
		if len(req.Suffixes) == 0 {
			return true
		}
		for _, suf := range req.Suffixes {
			if suf != "" && strings.HasSuffix(name, suf) {
				return true
			}
		}
		return false
	}
	skipName := func(name string) bool {
		return strings.HasPrefix(name, ".") ||
			strings.HasSuffix(name, ".v6beam.part") ||
			strings.HasSuffix(name, ".v6beam.state.json")
	}

	var files []protocol.RemoteFileInfo
	if req.Recursive {
		err = filepath.WalkDir(targetDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				if path != targetDir && strings.HasPrefix(name, ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if skipName(name) || !matchSuffix(name) {
				return nil
			}
			info, err := d.Info()
			if err != nil || !info.Mode().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(absRoot, path)
			if err != nil {
				return nil
			}
			files = append(files, protocol.RemoteFileInfo{
				Path:        filepath.ToSlash(rel),
				Size:        info.Size(),
				ModTimeUnix: info.ModTime().Unix(),
			})
			return nil
		})
	} else {
		entries, readErr := os.ReadDir(targetDir)
		if readErr != nil {
			err = readErr
		} else {
			for _, d := range entries {
				if d.IsDir() {
					continue
				}
				name := d.Name()
				if skipName(name) || !matchSuffix(name) {
					continue
				}
				info, infoErr := d.Info()
				if infoErr != nil || !info.Mode().IsRegular() {
					continue
				}
				rel, relErr := filepath.Rel(absRoot, filepath.Join(targetDir, name))
				if relErr != nil {
					continue
				}
				files = append(files, protocol.RemoteFileInfo{
					Path:        filepath.ToSlash(rel),
					Size:        info.Size(),
					ModTimeUnix: info.ModTime().Unix(),
				})
			}
		}
	}
	if err != nil {
		return &protocol.ListFilesResp{Error: err.Error()}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return &protocol.ListFilesResp{Files: files}
}

func (s *Server) handlePullManifest(req *protocol.PullManifestReq) *protocol.ManifestResp {
	chunkSize := req.ChunkSize
	if chunkSize < MinChunkSize || chunkSize > MaxChunkSize {
		chunkSize = DefaultChunkSize
	}
	fullPath, err := s.safePath(req.RemotePath)
	if err != nil {
		return &protocol.ManifestResp{Error: err.Error()}
	}
	size, fileHash, err := s.fileHash(fullPath)
	if err != nil {
		return &protocol.ManifestResp{Error: err.Error()}
	}
	var tid [16]byte
	var salt [16]byte
	_, _ = rand.Read(tid[:])
	_, _ = rand.Read(salt[:])

	numChunks := uint32(0)
	if size > 0 {
		numChunks = uint32((size + chunkSize - 1) / chunkSize)
	}
	return &protocol.ManifestResp{
		TransferID: hex.EncodeToString(tid[:]),
		SaltHex:    hex.EncodeToString(salt[:]),
		FileSize:   size,
		ChunkSize:  chunkSize,
		NumChunks:  numChunks,
		FileSHA256: fileHash,
	}
}

func (s *Server) handlePushManifest(req *protocol.PushManifestReq) *protocol.PushManifestResp {
	if !s.AllowPush {
		return &protocol.PushManifestResp{Error: "push disabled on server"}
	}
	if req.ChunkSize < MinChunkSize || req.ChunkSize > MaxChunkSize {
		return &protocol.PushManifestResp{Error: "invalid chunk size"}
	}
	if req.FileSize < 0 {
		return &protocol.PushManifestResp{Error: "invalid file size"}
	}
	expectedChunks := uint32(0)
	if req.FileSize > 0 {
		expectedChunks = uint32((req.FileSize + req.ChunkSize - 1) / req.ChunkSize)
	}
	if req.NumChunks != expectedChunks {
		return &protocol.PushManifestResp{Error: fmt.Sprintf("num_chunks mismatch: got %d want %d", req.NumChunks, expectedChunks)}
	}
	tidBytes, err := hex.DecodeString(req.TransferID)
	if err != nil || len(tidBytes) != 16 {
		return &protocol.PushManifestResp{Error: "invalid transfer id"}
	}
	saltBytes, err := hex.DecodeString(req.SaltHex)
	if err != nil || len(saltBytes) != 16 {
		return &protocol.PushManifestResp{Error: "invalid salt"}
	}
	fullPath, err := s.safePath(req.RemotePath)
	if err != nil {
		return &protocol.PushManifestResp{Error: err.Error()}
	}
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
		return &protocol.PushManifestResp{Error: err.Error()}
	}

	partPath := fullPath + ".v6beam.part"
	metaPath := fullPath + ".v6beam.state.json"
	st := loadOrInitState(metaPath, req.TransferID, req.FileSize, req.ChunkSize, req.NumChunks, req.FileSHA256)
	if _, err := os.Stat(partPath); err != nil {
		st.Done = make(map[uint32]string)
	}
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return &protocol.PushManifestResp{Error: fmt.Errorf("open part file: %w", err).Error()}
	}
	if err := f.Truncate(req.FileSize); err != nil {
		_ = f.Close()
		return &protocol.PushManifestResp{Error: fmt.Errorf("preallocate part file: %w", err).Error()}
	}

	var tid [16]byte
	copy(tid[:], tidBytes)
	cipherName := req.Cipher
	if cipherName == "" {
		cipherName = crypto.CipherAESGCM
	}
	zstdLvl := req.ZstdLevel
	if zstdLvl <= 0 {
		zstdLvl = 2
	}

	now := time.Now()
	ap := &activePush{
		destPath:   fullPath,
		partPath:   partPath,
		metaPath:   metaPath,
		state:      st,
		file:       f,
		salt:       saltBytes,
		cipher:     cipherName,
		zstdLvl:    zstdLvl,
		tid:        tid,
		lastActive: now,
	}

	s.pushMu.Lock()
	// Reap abandoned push sessions (>10m idle) and replace any prior session for the same destPath.
	// On-disk .part and .state.json remain intact for future resumption.
	for oldID, oldAP := range s.pushState {
		oldAP.mu.Lock()
		isStale := now.Sub(oldAP.lastActive) > pushIdleTTL
		sameDest := oldAP.destPath == fullPath
		if isStale || sameDest {
			oldAP.closeFileLocked()
			oldAP.mu.Unlock()
			delete(s.pushState, oldID)
		} else {
			oldAP.mu.Unlock()
		}
	}
	s.pushState[req.TransferID] = ap
	s.pushMu.Unlock()

	have := make([]uint32, 0, len(st.Done))
	for idx := range st.Done {
		have = append(have, idx)
	}
	sort.Slice(have, func(i, j int) bool { return have[i] < have[j] })
	return &protocol.PushManifestResp{HaveChunks: have}
}

func (s *Server) handlePushChunk(
	hdr *protocol.PushChunkHeader,
	frame *protocol.ChunkFrame,
	cachedCodecKey *string,
	cachedCodec **crypto.ChunkCodec,
) *protocol.ChunkAck {
	if !s.AllowPush {
		return &protocol.ChunkAck{ChunkIndex: hdr.ChunkIndex, OK: false, Error: "push disabled on server"}
	}
	if frame.ChunkIndex != hdr.ChunkIndex {
		return &protocol.ChunkAck{ChunkIndex: hdr.ChunkIndex, OK: false, Error: "chunk index mismatch"}
	}
	s.pushMu.Lock()
	ap, ok := s.pushState[hdr.TransferID]
	s.pushMu.Unlock()
	if !ok {
		return &protocol.ChunkAck{ChunkIndex: hdr.ChunkIndex, OK: false, Error: "unknown push transfer id"}
	}

	codecKey := "push:" + hex.EncodeToString(ap.salt) + ":" + ap.cipher
	if *cachedCodecKey != codecKey {
		if *cachedCodec != nil {
			(*cachedCodec).Close()
			*cachedCodec = nil
			*cachedCodecKey = ""
		}
		codec, err := crypto.NewChunkCodecWithCipher(s.PSK, ap.salt, ap.zstdLvl, ap.cipher)
		if err != nil {
			return &protocol.ChunkAck{ChunkIndex: hdr.ChunkIndex, OK: false, Error: err.Error()}
		}
		*cachedCodec = codec
		*cachedCodecKey = codecKey
	}

	plain, err := (*cachedCodec).Open(ap.tid, frame.ChunkIndex, frame.RawLen, frame.Flags, frame.Ciphertext)
	if err != nil {
		return &protocol.ChunkAck{ChunkIndex: hdr.ChunkIndex, OK: false, Error: err.Error()}
	}
	gotHash := sha256.Sum256(plain)
	if gotHash != frame.PlainHash {
		return &protocol.ChunkAck{ChunkIndex: hdr.ChunkIndex, OK: false, Error: "chunk sha256 mismatch"}
	}

	ap.mu.Lock()
	defer ap.mu.Unlock()
	if ap.file == nil {
		return &protocol.ChunkAck{ChunkIndex: hdr.ChunkIndex, OK: false, Error: "push session already closed"}
	}
	if hdr.ChunkIndex >= ap.state.NumChunks {
		return &protocol.ChunkAck{ChunkIndex: hdr.ChunkIndex, OK: false, Error: "chunk index out of bounds"}
	}
	offset := int64(hdr.ChunkIndex) * ap.state.ChunkSize
	if offset < 0 || offset+int64(len(plain)) > ap.state.FileSize {
		return &protocol.ChunkAck{ChunkIndex: hdr.ChunkIndex, OK: false, Error: "chunk write exceeds declared file size"}
	}
	if _, err := ap.file.WriteAt(plain, offset); err != nil {
		return &protocol.ChunkAck{ChunkIndex: hdr.ChunkIndex, OK: false, Error: err.Error()}
	}
	ap.lastActive = time.Now()
	ap.state.Done[hdr.ChunkIndex] = hex.EncodeToString(gotHash[:])
	if len(ap.state.Done)%4 == 0 || len(ap.state.Done) == int(ap.state.NumChunks) {
		_ = saveStateAtomic(ap.metaPath, ap.state)
	}
	return &protocol.ChunkAck{ChunkIndex: hdr.ChunkIndex, OK: true}
}

func (s *Server) handlePushFinalize(req *protocol.PushFinalizeReq) *protocol.PushFinalizeResp {
	if !s.AllowPush {
		return &protocol.PushFinalizeResp{OK: false, Error: "push disabled on server"}
	}
	s.pushMu.Lock()
	ap, ok := s.pushState[req.TransferID]
	if ok {
		delete(s.pushState, req.TransferID)
	}
	s.pushMu.Unlock()
	if !ok {
		return &protocol.PushFinalizeResp{OK: false, Error: "unknown push transfer id"}
	}

	ap.mu.Lock()
	defer ap.mu.Unlock()
	if ap.file != nil {
		if err := ap.file.Sync(); err != nil {
			ap.closeFileLocked()
			return &protocol.PushFinalizeResp{OK: false, Error: fmt.Errorf("sync part: %w", err).Error()}
		}
		ap.closeFileLocked()
	}

	finalHash, err := computeFileSHA256(ap.partPath)
	if err != nil {
		return &protocol.PushFinalizeResp{OK: false, Error: fmt.Errorf("hash part: %w", err).Error()}
	}
	if finalHash != ap.state.FileSHA256 {
		_ = saveStateAtomic(ap.metaPath, ap.state)
		return &protocol.PushFinalizeResp{
			OK:    false,
			Error: fmt.Errorf("full file sha256 mismatch: got %s want %s", finalHash, ap.state.FileSHA256).Error(),
		}
	}
	if err := os.Rename(ap.partPath, ap.destPath); err != nil {
		return &protocol.PushFinalizeResp{OK: false, Error: fmt.Errorf("atomic rename: %w", err).Error()}
	}
	_ = os.Remove(ap.metaPath)

	// Invalidate server hashCache for updated file
	s.mu.Lock()
	delete(s.hashCache, ap.destPath)
	s.mu.Unlock()

	return &protocol.PushFinalizeResp{OK: true, FileSHA256: finalHash}
}

// ListFiles queries remote files over an authenticated mTLS stream (zero SSH dependency).
func ListFiles(ctx context.Context, sess transport.ClientSession, req *protocol.ListFilesReq) ([]protocol.RemoteFileInfo, error) {
	if req == nil {
		req = &protocol.ListFilesReq{}
	}
	maxAttempts := 1
	if transport.IsPooled(sess) {
		maxAttempts = 2
	}
	var (
		resp    protocol.ListFilesResp
		lastErr error
	)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		st, err := sess.OpenStream(ctx)
		if err != nil {
			lastErr = fmt.Errorf("open list stream: %w", err)
			break
		}
		if err := protocol.WriteJSONFrame(st, protocol.OpListFiles, req); err != nil {
			transport.DiscardStream(st)
			lastErr = fmt.Errorf("send list req: %w", err)
			continue
		}
		if _, err := protocol.ReadJSONFrame(st, &resp); err != nil {
			transport.DiscardStream(st)
			lastErr = fmt.Errorf("read list resp: %w", err)
			continue
		}
		_ = st.Close()
		lastErr = nil
		break
	}
	if lastErr != nil {
		return nil, lastErr
	}
	if resp.Error != "" {
		return nil, fmt.Errorf("server list error: %s", resp.Error)
	}
	return resp.Files, nil
}

// PullOptions configures a client pull transfer.
type PullOptions struct {
	Transport  string
	Addr       string
	RemotePath string
	OutPath    string
	Streams    int
	Pipeline   int // In-flight pipelined chunk requests per stream
	ChunkSize  int64
	ZstdLevel  int
	EnableZstd bool
	Cipher     string // "aes-gcm" or "chacha20"
	PSK        []byte
	Session    transport.ClientSession
}

// Pull downloads RemotePath to OutPath using parallel pipelined encrypted chunks with SHA-256 resume.
func Pull(ctx context.Context, opts PullOptions) (*TransferStats, error) {
	if opts.Streams < 1 {
		opts.Streams = 4
	}
	if opts.Pipeline < 1 {
		opts.Pipeline = 4
	}
	if opts.Cipher == "" {
		opts.Cipher = crypto.CipherAESGCM
	}
	if opts.ChunkSize < MinChunkSize || opts.ChunkSize > MaxChunkSize {
		opts.ChunkSize = DefaultChunkSize
	}

	start := time.Now()

	// 1. Control stream: fetch manifest (with 1 auto-retry on stale pooled stream)
	req := &protocol.PullManifestReq{
		RemotePath: opts.RemotePath,
		ChunkSize:  opts.ChunkSize,
	}
	var manifest protocol.ManifestResp
	maxCtrlAttempts := 1
	if transport.IsPooled(opts.Session) {
		maxCtrlAttempts = 2
	}
	var ctrlErr error
	for attempt := 0; attempt < maxCtrlAttempts; attempt++ {
		ctrl, err := opts.Session.OpenStream(ctx)
		if err != nil {
			ctrlErr = fmt.Errorf("open control stream: %w", err)
			break
		}
		if err := protocol.WriteJSONFrame(ctrl, protocol.OpPullManifest, req); err != nil {
			transport.DiscardStream(ctrl)
			ctrlErr = fmt.Errorf("send manifest req: %w", err)
			continue
		}
		if _, err := protocol.ReadJSONFrame(ctrl, &manifest); err != nil {
			transport.DiscardStream(ctrl)
			ctrlErr = fmt.Errorf("read manifest resp: %w", err)
			continue
		}
		_ = ctrl.Close()
		ctrlErr = nil
		break
	}
	if ctrlErr != nil {
		return nil, ctrlErr
	}
	if manifest.Error != "" {
		return nil, fmt.Errorf("server manifest error: %s", manifest.Error)
	}

	tidBytes, err := hex.DecodeString(manifest.TransferID)
	if err != nil || len(tidBytes) != 16 {
		return nil, fmt.Errorf("invalid transfer id")
	}
	var tid [16]byte
	copy(tid[:], tidBytes)
	saltBytes, err := hex.DecodeString(manifest.SaltHex)
	if err != nil || len(saltBytes) != 16 {
		return nil, fmt.Errorf("invalid salt")
	}

	if err := os.MkdirAll(filepath.Dir(opts.OutPath), 0o755); err != nil {
		return nil, err
	}
	partPath := opts.OutPath + ".v6beam.part"
	metaPath := opts.OutPath + ".v6beam.state.json"

	state := loadOrInitState(metaPath, manifest.TransferID, manifest.FileSize, manifest.ChunkSize, manifest.NumChunks, manifest.FileSHA256)
	if _, err := os.Stat(partPath); err != nil {
		state.Done = make(map[uint32]string)
	}

	partFile, err := os.OpenFile(partPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open part file: %w", err)
	}
	defer partFile.Close()
	if err := partFile.Truncate(manifest.FileSize); err != nil {
		return nil, fmt.Errorf("preallocate part file: %w", err)
	}

	pending := make([]uint32, 0, manifest.NumChunks)
	var resumed uint32
	for i := uint32(0); i < manifest.NumChunks; i++ {
		if _, ok := state.Done[i]; ok {
			resumed++
			continue
		}
		pending = append(pending, i)
	}

	workers := opts.Streams
	if workers > len(pending) {
		workers = len(pending)
	}

	jobs := make(chan uint32, len(pending))
	for _, idx := range pending {
		jobs <- idx
	}
	close(jobs)

	var (
		wg        sync.WaitGroup
		stateMu   sync.Mutex
		wireBytes atomic.Int64
		sentCount atomic.Uint32
		errOnce   sync.Once
		firstErr  error
	)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	setErr := func(e error) {
		errOnce.Do(func() {
			firstErr = e
			cancel()
		})
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codec, err := crypto.NewChunkCodecWithCipher(opts.PSK, saltBytes, opts.ZstdLevel, opts.Cipher)
			if err != nil {
				setErr(err)
				return
			}
			defer codec.Close()

			stream, err := opts.Session.OpenStream(runCtx)
			if err != nil {
				setErr(fmt.Errorf("open worker stream: %w", err))
				return
			}
			var (
				discardOnce sync.Once
				discarded   atomic.Bool
			)
			discardNow := func() {
				discardOnce.Do(func() {
					discarded.Store(true)
					transport.DiscardStream(stream)
				})
			}
			stopWatch := make(chan struct{})
			go func() {
				select {
				case <-runCtx.Done():
					discardNow()
				case <-stopWatch:
				}
			}()
			defer func() {
				close(stopWatch)
				if discarded.Load() || runCtx.Err() != nil {
					discardNow()
				} else {
					_ = stream.Close()
				}
			}()

			inFlight := make(chan uint32, opts.Pipeline)
			var writeErr error
			var wwg sync.WaitGroup
			wwg.Add(1)
			go func() {
				defer wwg.Done()
				defer close(inFlight)
				for chunkIdx := range jobs {
					if runCtx.Err() != nil {
						return
					}
					creq := &protocol.ChunkRequest{
						RemotePath: opts.RemotePath,
						TransferID: manifest.TransferID,
						SaltHex:    manifest.SaltHex,
						ChunkSize:  manifest.ChunkSize,
						ChunkIndex: chunkIdx,
						ZstdLevel:  opts.ZstdLevel,
						EnableZstd: opts.EnableZstd,
						Cipher:     opts.Cipher,
					}
					if err := protocol.WriteJSONFrame(stream, protocol.OpRequestChunk, creq); err != nil {
						writeErr = fmt.Errorf("write chunk req %d: %w", chunkIdx, err)
						discardNow()
						return
					}
					select {
					case inFlight <- chunkIdx:
					case <-runCtx.Done():
						discardNow()
						return
					}
				}
			}()

			for chunkIdx := range inFlight {
				frame, err := protocol.ReadChunkFrame(stream)
				if err != nil {
					discardNow()
					setErr(fmt.Errorf("read chunk %d: %w", chunkIdx, err))
					break
				}
				if frame.ChunkIndex != chunkIdx {
					discardNow()
					setErr(fmt.Errorf("chunk index mismatch: got %d want %d", frame.ChunkIndex, chunkIdx))
					break
				}
				wireBytes.Add(int64(len(frame.Ciphertext)) + 46)

				plain, err := codec.Open(tid, frame.ChunkIndex, frame.RawLen, frame.Flags, frame.Ciphertext)
				if err != nil {
					discardNow()
					setErr(err)
					break
				}
				gotHash := sha256.Sum256(plain)
				if gotHash != frame.PlainHash {
					discardNow()
					setErr(fmt.Errorf("chunk %d sha256 mismatch", chunkIdx))
					break
				}
				offset := int64(chunkIdx) * manifest.ChunkSize
				if _, err := partFile.WriteAt(plain, offset); err != nil {
					discardNow()
					setErr(fmt.Errorf("write chunk %d: %w", chunkIdx, err))
					break
				}
				sentCount.Add(1)

				stateMu.Lock()
				state.Done[chunkIdx] = hex.EncodeToString(gotHash[:])
				if len(state.Done)%4 == 0 || len(state.Done) == int(manifest.NumChunks) {
					_ = saveStateAtomic(metaPath, state)
				}
				stateMu.Unlock()
			}
			if discarded.Load() || runCtx.Err() != nil {
				discardNow()
			}
			wwg.Wait()
			if writeErr != nil {
				discardNow()
				setErr(writeErr)
			}
		}()
	}

	wg.Wait()
	if firstErr != nil {
		stateMu.Lock()
		_ = saveStateAtomic(metaPath, state)
		stateMu.Unlock()
		return nil, firstErr
	}

	if err := partFile.Sync(); err != nil {
		return nil, fmt.Errorf("sync part file: %w", err)
	}
	if err := partFile.Close(); err != nil {
		return nil, err
	}

	finalHash, err := computeFileSHA256(partPath)
	if err != nil {
		return nil, fmt.Errorf("verify full sha256: %w", err)
	}
	if finalHash != manifest.FileSHA256 {
		return nil, fmt.Errorf("full file sha256 mismatch: got %s want %s", finalHash, manifest.FileSHA256)
	}
	if err := os.Rename(partPath, opts.OutPath); err != nil {
		return nil, fmt.Errorf("atomic rename: %w", err)
	}
	_ = os.Remove(metaPath)

	dur := time.Since(start).Seconds()
	mbps := 0.0
	if dur > 0 {
		mbps = (float64(manifest.FileSize) / (1024.0 * 1024.0)) / dur
	}
	return &TransferStats{
		Mode:           "pull",
		Transport:      opts.Transport,
		Streams:        opts.Streams,
		ChunkSize:      manifest.ChunkSize,
		FileSize:       manifest.FileSize,
		WireBytes:      wireBytes.Load(),
		ChunksTotal:    manifest.NumChunks,
		ChunksResumed:  resumed,
		ChunksSent:     sentCount.Load(),
		DurationSec:    dur,
		ThroughputMBps: mbps,
		FileSHA256:     finalHash,
	}, nil
}

// PushOptions configures a client push transfer.
type PushOptions struct {
	Transport  string
	Addr       string
	LocalPath  string
	RemotePath string
	Streams    int
	Pipeline   int
	ChunkSize  int64
	ZstdLevel  int
	EnableZstd bool
	Cipher     string
	PSK        []byte
	Session    transport.ClientSession
}

// Push uploads LocalPath to RemotePath using parallel pipelined encrypted chunks with SHA-256 resume.
func Push(ctx context.Context, opts PushOptions) (*TransferStats, error) {
	if opts.Streams < 1 {
		opts.Streams = 4
	}
	if opts.Pipeline < 1 {
		opts.Pipeline = 4
	}
	if opts.Cipher == "" {
		opts.Cipher = crypto.CipherAESGCM
	}
	if opts.ChunkSize < MinChunkSize || opts.ChunkSize > MaxChunkSize {
		opts.ChunkSize = DefaultChunkSize
	}

	start := time.Now()

	stInfo, err := os.Stat(opts.LocalPath)
	if err != nil {
		return nil, fmt.Errorf("stat local file: %w", err)
	}
	if stInfo.IsDir() {
		return nil, fmt.Errorf("local path is a directory")
	}
	fileSize := stInfo.Size()
	fileHash, err := computeFileSHA256(opts.LocalPath)
	if err != nil {
		return nil, fmt.Errorf("hash local file: %w", err)
	}

	var tid [16]byte
	var salt [16]byte
	_, _ = rand.Read(tid[:])
	_, _ = rand.Read(salt[:])
	tidHex := hex.EncodeToString(tid[:])
	saltHex := hex.EncodeToString(salt[:])

	numChunks := uint32(0)
	if fileSize > 0 {
		numChunks = uint32((fileSize + opts.ChunkSize - 1) / opts.ChunkSize)
	}

	// 1. Control stream: negotiate push manifest & resume state
	mreq := &protocol.PushManifestReq{
		RemotePath: opts.RemotePath,
		TransferID: tidHex,
		SaltHex:    saltHex,
		FileSize:   fileSize,
		ChunkSize:  opts.ChunkSize,
		NumChunks:  numChunks,
		FileSHA256: fileHash,
		Cipher:     opts.Cipher,
		ZstdLevel:  opts.ZstdLevel,
	}
	var mresp protocol.PushManifestResp
	maxCtrlAttempts := 1
	if transport.IsPooled(opts.Session) {
		maxCtrlAttempts = 2
	}
	var ctrlErr error
	for attempt := 0; attempt < maxCtrlAttempts; attempt++ {
		ctrl, err := opts.Session.OpenStream(ctx)
		if err != nil {
			ctrlErr = fmt.Errorf("open push control stream: %w", err)
			break
		}
		if err := protocol.WriteJSONFrame(ctrl, protocol.OpPushManifest, mreq); err != nil {
			transport.DiscardStream(ctrl)
			ctrlErr = fmt.Errorf("send push manifest: %w", err)
			continue
		}
		if _, err := protocol.ReadJSONFrame(ctrl, &mresp); err != nil {
			transport.DiscardStream(ctrl)
			ctrlErr = fmt.Errorf("read push manifest resp: %w", err)
			continue
		}
		_ = ctrl.Close()
		ctrlErr = nil
		break
	}
	if ctrlErr != nil {
		return nil, ctrlErr
	}
	if mresp.Error != "" {
		return nil, fmt.Errorf("server push manifest error: %s", mresp.Error)
	}

	haveSet := make(map[uint32]bool, len(mresp.HaveChunks))
	for _, idx := range mresp.HaveChunks {
		haveSet[idx] = true
	}

	pending := make([]uint32, 0, numChunks)
	var resumed uint32
	for i := uint32(0); i < numChunks; i++ {
		if haveSet[i] {
			resumed++
			continue
		}
		pending = append(pending, i)
	}

	srcFile, err := os.Open(opts.LocalPath)
	if err != nil {
		return nil, fmt.Errorf("open local file: %w", err)
	}
	defer srcFile.Close()

	workers := opts.Streams
	if workers > len(pending) {
		workers = len(pending)
	}

	jobs := make(chan uint32, len(pending))
	for _, idx := range pending {
		jobs <- idx
	}
	close(jobs)

	var (
		wg        sync.WaitGroup
		wireBytes atomic.Int64
		sentCount atomic.Uint32
		errOnce   sync.Once
		firstErr  error
	)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	setErr := func(e error) {
		errOnce.Do(func() {
			firstErr = e
			cancel()
		})
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codec, err := crypto.NewChunkCodecWithCipher(opts.PSK, salt[:], opts.ZstdLevel, opts.Cipher)
			if err != nil {
				setErr(err)
				return
			}
			defer codec.Close()

			stream, err := opts.Session.OpenStream(runCtx)
			if err != nil {
				setErr(fmt.Errorf("open push worker stream: %w", err))
				return
			}
			var (
				discardOnce sync.Once
				discarded   atomic.Bool
			)
			discardNow := func() {
				discardOnce.Do(func() {
					discarded.Store(true)
					transport.DiscardStream(stream)
				})
			}
			stopWatch := make(chan struct{})
			go func() {
				select {
				case <-runCtx.Done():
					discardNow()
				case <-stopWatch:
				}
			}()
			defer func() {
				close(stopWatch)
				if discarded.Load() || runCtx.Err() != nil {
					discardNow()
				} else {
					_ = stream.Close()
				}
			}()

			inFlight := make(chan uint32, opts.Pipeline)
			var writeErr error
			var wwg sync.WaitGroup
			wwg.Add(1)
			go func() {
				defer wwg.Done()
				defer close(inFlight)
				buf := make([]byte, opts.ChunkSize)
				for chunkIdx := range jobs {
					if runCtx.Err() != nil {
						return
					}
					offset := int64(chunkIdx) * opts.ChunkSize
					n, rerr := srcFile.ReadAt(buf, offset)
					if rerr != nil && !errors.Is(rerr, io.EOF) {
						writeErr = fmt.Errorf("read local chunk %d: %w", chunkIdx, rerr)
						discardNow()
						return
					}
					plain := buf[:n]
					plainHash := sha256.Sum256(plain)
					ct, flags, serr := codec.Seal(tid, chunkIdx, plain, opts.EnableZstd)
					if serr != nil {
						writeErr = fmt.Errorf("seal chunk %d: %w", chunkIdx, serr)
						discardNow()
						return
					}
					hdr := &protocol.PushChunkHeader{
						TransferID: tidHex,
						ChunkIndex: chunkIdx,
					}
					if err := protocol.WriteJSONFrame(stream, protocol.OpPushChunk, hdr); err != nil {
						writeErr = fmt.Errorf("write push hdr %d: %w", chunkIdx, err)
						discardNow()
						return
					}
					frame := &protocol.ChunkFrame{
						ChunkIndex: chunkIdx,
						RawLen:     uint32(len(plain)),
						Flags:      flags,
						PlainHash:  plainHash,
						Ciphertext: ct,
					}
					if err := protocol.WriteChunkFrame(stream, frame); err != nil {
						writeErr = fmt.Errorf("write push frame %d: %w", chunkIdx, err)
						discardNow()
						return
					}
					wireBytes.Add(int64(len(ct)) + 46)
					select {
					case inFlight <- chunkIdx:
					case <-runCtx.Done():
						discardNow()
						return
					}
				}
			}()

			for chunkIdx := range inFlight {
				var ack protocol.ChunkAck
				if _, err := protocol.ReadJSONFrame(stream, &ack); err != nil {
					discardNow()
					setErr(fmt.Errorf("read push ack %d: %w", chunkIdx, err))
					break
				}
				if !ack.OK || ack.ChunkIndex != chunkIdx {
					discardNow()
					setErr(fmt.Errorf("push chunk %d rejected: %s", chunkIdx, ack.Error))
					break
				}
				sentCount.Add(1)
			}
			if discarded.Load() || runCtx.Err() != nil {
				discardNow()
			}
			wwg.Wait()
			if writeErr != nil {
				discardNow()
				setErr(writeErr)
			}
		}()
	}

	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}

	// Finalize on server (full SHA-256 verification + atomic rename, with 1 retry on stale pooled stream)
	var finResp protocol.PushFinalizeResp
	maxFinAttempts := 1
	if transport.IsPooled(opts.Session) {
		maxFinAttempts = 2
	}
	var finErr error
	for attempt := 0; attempt < maxFinAttempts; attempt++ {
		finStream, err := opts.Session.OpenStream(ctx)
		if err != nil {
			finErr = fmt.Errorf("open finalize stream: %w", err)
			break
		}
		if err := protocol.WriteJSONFrame(finStream, protocol.OpPushFinalize, &protocol.PushFinalizeReq{TransferID: tidHex}); err != nil {
			transport.DiscardStream(finStream)
			finErr = fmt.Errorf("send finalize: %w", err)
			continue
		}
		if _, err := protocol.ReadJSONFrame(finStream, &finResp); err != nil {
			transport.DiscardStream(finStream)
			finErr = fmt.Errorf("read finalize resp: %w", err)
			continue
		}
		_ = finStream.Close()
		finErr = nil
		break
	}
	if finErr != nil {
		return nil, finErr
	}
	if !finResp.OK {
		return nil, fmt.Errorf("server push finalize failed: %s", finResp.Error)
	}

	dur := time.Since(start).Seconds()
	mbps := 0.0
	if dur > 0 {
		mbps = (float64(fileSize) / (1024.0 * 1024.0)) / dur
	}
	return &TransferStats{
		Mode:           "push",
		Transport:      opts.Transport,
		Streams:        opts.Streams,
		ChunkSize:      opts.ChunkSize,
		FileSize:       fileSize,
		WireBytes:      wireBytes.Load(),
		ChunksTotal:    numChunks,
		ChunksResumed:  resumed,
		ChunksSent:     sentCount.Load(),
		DurationSec:    dur,
		ThroughputMBps: mbps,
		FileSHA256:     finResp.FileSHA256,
	}, nil
}

// SyncOptions configures an incremental remote-to-local directory sync.
type SyncOptions struct {
	Transport     string
	Addr          string
	UsedFallback  bool
	RemoteDir     string
	OutDir        string
	Recursive     bool
	Suffixes      []string
	AlwaysRefresh map[string]bool
	Streams       int
	Pipeline      int
	ChunkSize     int64
	ZstdLevel     int
	EnableZstd    bool
	Cipher        string
	PSK           []byte
	Session       transport.ClientSession
}

// Sync lists remote files via OpListFiles and pulls all missing or size-changed files over a warm session.
func Sync(ctx context.Context, opts SyncOptions) (*SyncStats, error) {
	tStart := time.Now()
	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir out-dir: %w", err)
	}
	files, err := ListFiles(ctx, opts.Session, &protocol.ListFilesReq{
		Dir:       opts.RemoteDir,
		Recursive: opts.Recursive,
		Suffixes:  opts.Suffixes,
	})
	if err != nil {
		return nil, err
	}

	stats := &SyncStats{
		Transport:    opts.Transport,
		Addr:         opts.Addr,
		UsedFallback: opts.UsedFallback,
		FilesListed:  len(files),
	}

	absOutDir, err := filepath.Abs(opts.OutDir)
	if err != nil {
		return nil, fmt.Errorf("abs out-dir: %w", err)
	}
	for _, rf := range files {
		if hasDotDotSegment(rf.Path) {
			return nil, fmt.Errorf("unsafe remote path in list: %q", rf.Path)
		}
		relLocal := rf.Path
		if opts.RemoteDir != "" && opts.RemoteDir != "." && opts.RemoteDir != "/" {
			prefix := strings.Trim(filepath.ToSlash(opts.RemoteDir), "/") + "/"
			relLocal = strings.TrimPrefix(relLocal, prefix)
		}
		if hasDotDotSegment(relLocal) {
			return nil, fmt.Errorf("unsafe local target path: %q", relLocal)
		}
		localPath := filepath.Join(absOutDir, filepath.FromSlash(relLocal))
		absLocal, err := filepath.Abs(localPath)
		if err != nil || !strings.HasPrefix(absLocal, absOutDir+string(os.PathSeparator)) {
			return nil, fmt.Errorf("sync target escapes out-dir: %q", rf.Path)
		}
		baseName := filepath.Base(rf.Path)

		forceRefresh := opts.AlwaysRefresh != nil && (opts.AlwaysRefresh[baseName] || opts.AlwaysRefresh[rf.Path])
		if !forceRefresh {
			if st, err := os.Stat(localPath); err == nil && st.Mode().IsRegular() && st.Size() == rf.Size {
				stats.FilesSkipped++
				continue
			}
		}

		res, err := Pull(ctx, PullOptions{
			Transport:  opts.Transport,
			Addr:       opts.Addr,
			RemotePath: rf.Path,
			OutPath:    localPath,
			Streams:    opts.Streams,
			Pipeline:   opts.Pipeline,
			ChunkSize:  opts.ChunkSize,
			ZstdLevel:  opts.ZstdLevel,
			EnableZstd: opts.EnableZstd,
			Cipher:     opts.Cipher,
			PSK:        opts.PSK,
			Session:    opts.Session,
		})
		if err != nil {
			return nil, fmt.Errorf("sync pull %s: %w", rf.Path, err)
		}
		stats.FilesSynced++
		stats.TotalBytes += res.FileSize
		stats.Items = append(stats.Items, res)
	}

	stats.DurationSec = time.Since(tStart).Seconds()
	if stats.DurationSec > 0 && stats.TotalBytes > 0 {
		stats.ThroughputMBps = (float64(stats.TotalBytes) / (1024.0 * 1024.0)) / stats.DurationSec
	}
	return stats, nil
}

func computeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func loadOrInitState(metaPath, transferID string, fileSize, chunkSize int64, numChunks uint32, fileSHA string) *ResumeState {
	raw, err := os.ReadFile(metaPath)
	if err == nil {
		var st ResumeState
		if json.Unmarshal(raw, &st) == nil &&
			st.FileSize == fileSize &&
			st.ChunkSize == chunkSize &&
			st.NumChunks == numChunks &&
			st.FileSHA256 == fileSHA {
			if st.Done == nil {
				st.Done = make(map[uint32]string)
			}
			return &st
		}
	}
	return &ResumeState{
		TransferID: transferID,
		FileSize:   fileSize,
		ChunkSize:  chunkSize,
		NumChunks:  numChunks,
		FileSHA256: fileSHA,
		Done:       make(map[uint32]string),
	}
}

func saveStateAtomic(metaPath string, st *ResumeState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := metaPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, metaPath)
}
