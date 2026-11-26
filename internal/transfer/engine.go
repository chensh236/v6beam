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
	"os"
	"path/filepath"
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

// Server serves authenticated pull (and optional push) requests from RootDir.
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
	mu       sync.Mutex
	destPath string
	partPath string
	metaPath string
	state    *ResumeState
	file     *os.File
	codec    *crypto.ChunkCodec
	tid      [16]byte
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

func (s *Server) safePath(rel string) (string, error) {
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

	// Per-stream cached codec & open file for chunk pull hot path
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

		default:
			return
		}
	}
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
	have := make([]uint32, 0, len(st.Done))
	for idx := range st.Done {
		have = append(have, idx)
	}
	_ = partPath
	return &protocol.PushManifestResp{HaveChunks: have}
}

// PullOptions configures a client pull transfer.
type PullOptions struct {
	Transport  string
	Addr       string
	RemotePath string
	OutPath    string
	Streams    int
	Pipeline   int    // In-flight pipelined chunk requests per stream (eliminates inter-chunk RTT gaps)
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
	// If part file doesn't exist, reset done map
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

	// Build pending chunk queue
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
	if workers > len(pending) && len(pending) > 0 {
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

			// Full-duplex pipelining: writer pre-issues up to opts.Pipeline requests ahead
			// so the trans-oceanic pipe stays saturated with zero inter-chunk RTT idle gaps.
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
			// Always tear down dirty/cancelled stream BEFORE waiting on writer so writer cannot block forever.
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

	// Verify full-file SHA-256 before atomic promote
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
