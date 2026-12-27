// Copyright (c) 2026 IoTeX Foundation
// This source code is provided 'as is' and no warranties are given as to title or non-infringement, merchantability
// or fitness for purpose and, to the extent permitted by law, all liability for your use of the code is disclaimed.
// This source code is governed by Apache License 2.0 that can be found in the LICENSE file.

// bunkernet-cli is the standalone developer CLI for the BunkerNet Post-Quantum Hub (Chain 4691):
//
//	bunkernet-cli scorecard
//	bunkernet-cli init      --name my-pq-chain --alg compactmq --out ./my-pq-chain
//	bunkernet-cli test      --alg compactmq --threshold 3 --committee 4
//	bunkernet-cli probe     --bin ./my-pq-chain/verify_qc.bin
//	bunkernet-cli sidecar   --alg compactmq --keyfile ./my-pq-chain/committee-seed.json --sock /tmp/my-pq-chain.sock
//	bunkernet-cli register  --name my-pq-chain --alg compactmq --keyfile ./my-pq-chain/committee-seed.json --bounty-bpq 100
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/iotexproject/bunkernet-sdk/pkg/rv64im"
	"github.com/iotexproject/bunkernet-sdk/pkg/subnet"
)

const (
	Version                  = "v0.1.0"
	DefaultHubRPC            = "https://bunkerpq.ai/rpc"
	DefaultHubAPI            = "https://bunkerpq.ai"
	DefaultLightClientRegHex = "0x5EFb5086825E956F57410C56DfB07E3307091bdC"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	sub := os.Args[1]
	args := os.Args[2:]
	var err error
	switch sub {
	case "init":
		err = cmdInit(args)
	case "test":
		err = cmdTest(args)
	case "probe":
		err = cmdProbe(args)
	case "sidecar":
		err = cmdSidecar(args)
	case "register":
		err = cmdRegister(args)
	case "scorecard":
		err = cmdScorecard(args)
	case "version", "--version", "-v":
		fmt.Printf("bunkernet-cli %s\n", Version)
		return
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", sub)
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Printf(`bunkernet-cli %s — BunkerNet Post-Quantum Consensus & Chain-Connect SDK

Subcommands:
  scorecard  Query live connected chains and RV64IM verification telemetry on Hub Chain 4691
  init       Scaffold a new PQ consensus manifest, committee keys, and RV64IM VerifyQC binary
  test       Run local KeyGen -> SignVote -> AggregateQC -> RV64IM VerifyQC benchmark
  probe      Validate and benchmark any compiled RV64IM verifier binary (.bin) locally
  sidecar    Start an isolated Unix-domain-socket (mode 0600) PQ consensus crypto sidecar
  register   Register a built-in or custom RV64IM VerifyQC binary on BunkerNet Hub Chain 4691
  version    Print CLI version

Defaults:
  --hub-rpc   %s (Chain ID 4691)
  --registry  %s
`, Version, DefaultHubRPC, DefaultLightClientRegHex)
}

func makePlugin(alg, name string, threshold, committee int) (subnet.ConsensusCryptoPlugin, error) {
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "compactmq", "uov":
		return subnet.NewCompactMQPlugin(name, uint16(threshold), uint16(committee)), nil
	case "quorum", "wots", "wots-quorum", "xmss":
		return subnet.NewWOTSQuorumPlugin(name, uint16(threshold), uint16(committee)), nil
	case "canary", "canary-weak":
		return subnet.NewCanaryWeakPlugin(name, uint16(threshold), uint16(committee)), nil
	default:
		return nil, fmt.Errorf("unsupported algorithm %q (supported: compactmq, quorum, canary)", alg)
	}
}

func resolveRegistryAddress(rawFlag, hubRPC string) (common.Address, error) {
	trimmed := strings.TrimSpace(rawFlag)
	if trimmed != "" && !strings.EqualFold(trimmed, "auto") {
		if !common.IsHexAddress(trimmed) {
			return common.Address{}, fmt.Errorf("invalid --registry address %q", trimmed)
		}
		return common.HexToAddress(trimmed), nil
	}
	if strings.Contains(hubRPC, "bunkerpq.ai") {
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get(DefaultHubAPI + "/api/network")
		if err == nil {
			defer resp.Body.Close()
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			var payload struct {
				Contracts struct {
					LightClientRegistry string `json:"lightClientRegistry"`
				} `json:"contracts"`
			}
			if json.Unmarshal(body, &payload) == nil && common.IsHexAddress(payload.Contracts.LightClientRegistry) {
				return common.HexToAddress(payload.Contracts.LightClientRegistry), nil
			}
		}
		return common.HexToAddress(DefaultLightClientRegHex), nil
	}
	if trimmed == "" {
		return common.HexToAddress(DefaultLightClientRegHex), nil
	}
	return common.Address{}, fmt.Errorf("could not auto-discover --registry for %s; pass --registry 0x...", hubRPC)
}

type subnetManifest struct {
	Name          string `json:"name"`
	Alg           string `json:"alg"`
	AlgFamily     string `json:"algFamily"`
	ThresholdNum  uint16 `json:"thresholdNum"`
	ThresholdDen  uint16 `json:"thresholdDen"`
	TargetBlockMs uint32 `json:"targetBlockMs"`
	MaxVerifyGas  uint64 `json:"maxVerifyGas"`
	CommitteeRoot string `json:"committeeRoot"`
	VerifyQCBin   string `json:"verifyQCBin"`
	VerifyQCBytes int    `json:"verifyQCBytes"`
}

type subnetSeedFile struct {
	SeedHex string `json:"seedHex"`
}

func loadSeedFromFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read seed file %s: %w", path, err)
	}
	var sf subnetSeedFile
	if err := json.Unmarshal(b, &sf); err != nil {
		return nil, fmt.Errorf("parse seed file %s: %w", path, err)
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(sf.SeedHex), "0x"))
	if err != nil || len(raw) == 0 {
		return nil, fmt.Errorf("invalid seedHex in %s", path)
	}
	return raw, nil
}

func resolveSeed(keyFile, explicitSeed string) ([]byte, error) {
	if keyFile != "" {
		return loadSeedFromFile(keyFile)
	}
	if explicitSeed != "" {
		return []byte(explicitSeed), nil
	}
	return nil, fmt.Errorf("either --keyfile (generated by `bunkernet-cli init`) or --seed is required")
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	name := fs.String("name", "my-pq-chain", "Connected chain display name")
	alg := fs.String("alg", "compactmq", "Consensus algorithm template (compactmq | quorum | canary)")
	seed := fs.String("seed", "", "Optional deterministic seed (default: fresh 32-byte CSPRNG seed saved to committee-seed.json mode 0600)")
	threshold := fs.Int("threshold", 3, "Quorum threshold numerator")
	committee := fs.Int("committee", 4, "Committee size denominator")
	outDir := fs.String("out", "./bunkernet-chain", "Output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var seedBytes []byte
	if *seed != "" {
		seedBytes = []byte(*seed)
	} else {
		seedBytes = make([]byte, 32)
		if _, err := rand.Read(seedBytes); err != nil {
			return fmt.Errorf("generate CSPRNG seed: %w", err)
		}
	}

	plugin, err := makePlugin(*alg, *name, *threshold, *committee)
	if err != nil {
		return err
	}
	info := plugin.Info()
	keys, err := plugin.KeyGen(seedBytes)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	seedPath := filepath.Join(*outDir, "committee-seed.json")
	sfBytes, err := json.MarshalIndent(subnetSeedFile{SeedHex: hex.EncodeToString(seedBytes)}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(seedPath, sfBytes, 0o600); err != nil {
		return err
	}
	binPath := filepath.Join(*outDir, "verify_qc.bin")
	if err := os.WriteFile(binPath, info.VerifyQCBin, 0o644); err != nil {
		return err
	}
	manifest := subnetManifest{
		Name:          info.Name,
		Alg:           *alg,
		AlgFamily:     info.AlgFamily,
		ThresholdNum:  info.ThresholdNum,
		ThresholdDen:  info.ThresholdDen,
		TargetBlockMs: info.TargetBlockMs,
		MaxVerifyGas:  info.MaxVerifyGas,
		CommitteeRoot: keys.CommitteeRoot.Hex(),
		VerifyQCBin:   binPath,
		VerifyQCBytes: len(info.VerifyQCBin),
	}
	mBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	mPath := filepath.Join(*outDir, "subnet.json")
	if err := os.WriteFile(mPath, mBytes, 0o644); err != nil {
		return err
	}
	fmt.Printf("Scaffolded BunkerNet Connected Chain in %s\n", *outDir)
	fmt.Printf("  Name:          %s (%s)\n", info.Name, info.AlgFamily)
	fmt.Printf("  Quorum:        %d-of-%d\n", info.ThresholdNum, info.ThresholdDen)
	fmt.Printf("  CommitteeRoot: %s\n", keys.CommitteeRoot.Hex())
	fmt.Printf("  RV64IM Binary: %s (%d bytes)\n", binPath, len(info.VerifyQCBin))
	fmt.Printf("  Manifest:      %s\n", mPath)
	fmt.Printf("  Secret Seed:   %s (mode 0600 — keep private; pass via --keyfile)\n", seedPath)
	return nil
}

func cmdTest(args []string) error {
	fs := flag.NewFlagSet("test", flag.ExitOnError)
	alg := fs.String("alg", "compactmq", "Consensus algorithm (compactmq | quorum | canary)")
	name := fs.String("name", "local-test-chain", "Chain name")
	threshold := fs.Int("threshold", 3, "Threshold numerator")
	committee := fs.Int("committee", 4, "Committee size")
	if err := fs.Parse(args); err != nil {
		return err
	}

	plugin, err := makePlugin(*alg, *name, *threshold, *committee)
	if err != nil {
		return err
	}
	info := plugin.Info()
	if err := rv64im.ValidateCode(info.VerifyQCBin); err != nil {
		return fmt.Errorf("RV64IM validation failed: %w", err)
	}

	t0 := time.Now()
	keys, err := plugin.KeyGen([]byte("bunkernet-cli-test-seed"))
	if err != nil {
		return err
	}
	keygenDur := time.Since(t0)

	var bitmap uint64
	for i := 0; i < *threshold; i++ {
		bitmap |= 1 << uint(i)
	}
	hdr := subnet.CheckpointHeader{
		CommitteeRoot: keys.CommitteeRoot,
		SubnetID:      0x9001,
		Height:        1,
		Round:         0,
		BlockHash:     sha256.Sum256([]byte("test-block-1")),
		OutboxRoot:    sha256.Sum256([]byte("test-outbox-1")),
		Bitmap:        bitmap,
	}

	t1 := time.Now()
	votes := make(map[uint16][]byte, *threshold)
	for i := uint16(0); i < uint16(*threshold); i++ {
		v, err := plugin.SignVote(i, hdr, keys.ValidatorKeys[i])
		if err != nil {
			return err
		}
		votes[i] = v
	}
	qc, err := plugin.AggregateQC(hdr, votes, keys.AggregatorKey)
	if err != nil {
		return err
	}
	aggDur := time.Since(t1)

	t2 := time.Now()
	valid, gasUsed, err := plugin.VerifyQC(hdr, qc)
	if err != nil {
		return err
	}
	verifyDur := time.Since(t2)
	if !valid {
		return fmt.Errorf("VerifyQC returned invalid for honest QC")
	}

	badQC := append([]byte(nil), qc...)
	badQC[len(badQC)-1] ^= 0xff
	validBad, _, _ := plugin.VerifyQC(hdr, badQC)
	if validBad {
		return fmt.Errorf("VerifyQC accepted tampered QC")
	}

	fmt.Printf("BunkerNet SDK Self-Test PASS\n")
	fmt.Printf("  Algorithm:        %s (%s)\n", info.Name, info.AlgFamily)
	fmt.Printf("  Quorum:           %d-of-%d\n", info.ThresholdNum, info.ThresholdDen)
	fmt.Printf("  RV64IM Binary:    %d bytes (pure RV64IM validated)\n", len(info.VerifyQCBin))
	fmt.Printf("  QC Wire Size:     %d bytes\n", len(qc))
	fmt.Printf("  RV64IM VerifyGas: %d / %d\n", gasUsed, info.MaxVerifyGas)
	fmt.Printf("  Timings:          KeyGen=%s  Sign+Agg=%s  RV64IM-Verify=%s\n",
		keygenDur.Round(time.Microsecond), aggDur.Round(time.Microsecond), verifyDur.Round(time.Microsecond))
	fmt.Printf("  Forgery Reject:   PASS\n")
	return nil
}

func cmdProbe(args []string) error {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	binPath := fs.String("bin", "", "Path to compiled RV64IM verifier binary (.bin)")
	frameHex := fs.String("frame-hex", "", "Optional hex-encoded input frame (128B QC header + qcBytes, or 32B cipher header + pk + msg + sig)")
	maxGas := fs.Uint64("max-gas", rv64im.MaxVerifyGasBunkerNet, "Maximum RV64IM sandbox gas budget")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*binPath) == "" {
		return fmt.Errorf("--bin <path/to/verifier.bin> is required")
	}
	code, err := os.ReadFile(*binPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", *binPath, err)
	}
	if err := rv64im.ValidateCode(code); err != nil {
		return fmt.Errorf("RV64IM ValidateCode failed (%d bytes): %w", len(code), err)
	}
	codeHash := crypto.Keccak256Hash(code)
	fmt.Printf("RV64IM Module Validated\n")
	fmt.Printf("  File:       %s\n", *binPath)
	fmt.Printf("  Code Size:  %d bytes (max %d)\n", len(code), rv64im.MaxModuleBytes)
	fmt.Printf("  Keccak256:  %s\n", codeHash.Hex())

	var frame []byte
	if strings.TrimSpace(*frameHex) != "" {
		frame, err = hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(*frameHex), "0x"))
		if err != nil {
			return fmt.Errorf("decode --frame-hex: %w", err)
		}
	} else {
		// Default synthetic 128-byte CheckpointHeader + 32-byte zero QC probe frame
		hdr := subnet.CheckpointHeader{
			CommitteeRoot: sha256.Sum256([]byte("probe-committee")),
			SubnetID:      0x9099,
			Height:        1,
			Round:         0,
			BlockHash:     sha256.Sum256([]byte("probe-block")),
			Bitmap:        0x7,
		}
		frame = subnet.EncodeQCFrame(hdr, make([]byte, 32))
	}

	t0 := time.Now()
	res := rv64im.Execute(code, frame, *maxGas)
	dur := time.Since(t0)

	fmt.Printf("  Frame Size: %d bytes (setupGas=%d)\n", len(frame), rv64im.SetupGas(len(code), len(frame)))
	fmt.Printf("  Steps:      %d RV64IM instructions in %s\n", res.Steps, dur.Round(time.Microsecond))
	fmt.Printf("  Gas Used:   %d / %d\n", res.GasUsed, *maxGas)
	if res.Trap != nil {
		fmt.Printf("  Outcome:    TRAP (%v)\n", res.Trap)
	} else {
		fmt.Printf("  Outcome:    HALT (valid=%v)\n", res.Valid)
	}
	return nil
}

func cmdSidecar(args []string) error {
	fs := flag.NewFlagSet("sidecar", flag.ExitOnError)
	alg := fs.String("alg", "compactmq", "Consensus algorithm (compactmq | quorum | canary)")
	name := fs.String("name", "bunkernet-sidecar", "Chain name")
	keyFile := fs.String("keyfile", "", "Path to committee-seed.json generated by `bunkernet-cli init`")
	seed := fs.String("seed", "", "Explicit committee seed (prefer --keyfile)")
	threshold := fs.Int("threshold", 3, "Threshold numerator")
	committee := fs.Int("committee", 4, "Committee size")
	sockPath := fs.String("sock", "/tmp/bunkernet-sidecar.sock", "Unix socket path (mode 0600)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	seedBytes, err := resolveSeed(*keyFile, *seed)
	if err != nil {
		return err
	}
	plugin, err := makePlugin(*alg, *name, *threshold, *committee)
	if err != nil {
		return err
	}
	keys, err := plugin.KeyGen(seedBytes)
	if err != nil {
		return err
	}
	srv, err := subnet.StartSidecarServer(*sockPath, plugin, keys)
	if err != nil {
		return err
	}
	defer srv.Close()

	fmt.Printf("BunkerNet Consensus Sidecar listening on unix://%s (mode 0600)\n", *sockPath)
	fmt.Printf("  Algorithm:     %s (%s)\n", plugin.Info().Name, plugin.Info().AlgFamily)
	fmt.Printf("  CommitteeRoot: %s\n", keys.CommitteeRoot.Hex())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	fmt.Println("Shutting down sidecar...")
	return nil
}

func cmdRegister(args []string) error {
	fs := flag.NewFlagSet("register", flag.ExitOnError)
	hubRPC := fs.String("hub-rpc", DefaultHubRPC, "BunkerNet Hub Web3 RPC URL (Chain ID 4691)")
	registryHex := fs.String("registry", "auto", "LightClientRegistry contract address (default: auto-discover on Chain 4691)")
	privHex := fs.String("privkey", "", "Registrar ECDSA private key hex (prefer BUNKERNET_PRIVATE_KEY env var)")
	alg := fs.String("alg", "compactmq", "Built-in algorithm template (compactmq | quorum | canary)")
	customBin := fs.String("bin", "", "Optional path to custom compiled RV64IM VerifyQC binary (.bin)")
	algFamily := fs.String("alg-family", "", "Custom algorithm family label when using --bin (e.g. Lattice-RingSIS)")
	committeeRootHex := fs.String("committee-root", "", "Explicit 32-byte committeeRoot hex when using --bin")
	name := fs.String("name", "Community-PQ-Chain", "Connected chain display name")
	keyFile := fs.String("keyfile", "", "Path to committee-seed.json generated by `bunkernet-cli init`")
	seed := fs.String("seed", "", "Explicit committee seed (prefer --keyfile)")
	threshold := fs.Int("threshold", 3, "Threshold numerator")
	committee := fs.Int("committee", 4, "Committee size")
	targetBlockMs := fs.Uint("target-block-ms", 1000, "Target block interval in milliseconds")
	maxVerifyGas := fs.Uint64("max-verify-gas", 15_000_000, "Max RV64IM verification gas per checkpoint")
	bountyBPQ := fs.Int64("bounty-bpq", 0, "Initial on-chain red-team bounty in whole BPQ (zero-value test fuel)")
	bountyStr := fs.String("bounty", "", "Initial on-chain red-team bounty in wei (overrides --bounty-bpq)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	rawPriv := strings.TrimSpace(*privHex)
	if rawPriv == "" {
		rawPriv = strings.TrimSpace(os.Getenv("BUNKERNET_PRIVATE_KEY"))
	}
	if rawPriv == "" {
		return fmt.Errorf("BUNKERNET_PRIVATE_KEY env var (or --privkey) is required to sign registerSubnet tx")
	}
	regAddr, err := resolveRegistryAddress(*registryHex, *hubRPC)
	if err != nil {
		return err
	}

	keyBytes, err := hex.DecodeString(strings.TrimPrefix(rawPriv, "0x"))
	if err != nil {
		return fmt.Errorf("decode private key: %w", err)
	}
	privKey, err := crypto.ToECDSA(keyBytes)
	if err != nil {
		return fmt.Errorf("parse private key: %w", err)
	}

	bounty := big.NewInt(0)
	if strings.TrimSpace(*bountyStr) != "" {
		var ok bool
		bounty, ok = new(big.Int).SetString(strings.TrimSpace(*bountyStr), 10)
		if !ok || bounty.Sign() < 0 {
			return fmt.Errorf("invalid --bounty wei value %q", *bountyStr)
		}
	} else if *bountyBPQ > 0 {
		oneBPQ := new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
		bounty = new(big.Int).Mul(big.NewInt(*bountyBPQ), oneBPQ)
	}

	var info subnet.PluginInfo
	var committeeRoot common.Hash

	if strings.TrimSpace(*customBin) != "" {
		code, err := os.ReadFile(*customBin)
		if err != nil {
			return fmt.Errorf("read --bin %s: %w", *customBin, err)
		}
		if err := rv64im.ValidateCode(code); err != nil {
			return fmt.Errorf("custom --bin failed RV64IM ValidateCode: %w", err)
		}
		if strings.TrimSpace(*committeeRootHex) == "" {
			return fmt.Errorf("--committee-root 0x<32-byte-hex> is required when registering a custom --bin")
		}
		committeeRoot = common.HexToHash(strings.TrimSpace(*committeeRootHex))
		fam := strings.TrimSpace(*algFamily)
		if fam == "" {
			fam = "Custom-RV64IM-PQ"
		}
		info = subnet.PluginInfo{
			Name:          *name,
			AlgFamily:     fam,
			ThresholdNum:  uint16(*threshold),
			ThresholdDen:  uint16(*committee),
			TargetBlockMs: uint32(*targetBlockMs),
			MaxVerifyGas:  *maxVerifyGas,
			VerifyQCBin:   code,
		}
	} else {
		seedBytes, err := resolveSeed(*keyFile, *seed)
		if err != nil {
			return err
		}
		plugin, err := makePlugin(*alg, *name, *threshold, *committee)
		if err != nil {
			return err
		}
		keys, err := plugin.KeyGen(seedBytes)
		if err != nil {
			return err
		}
		info = plugin.Info()
		committeeRoot = keys.CommitteeRoot
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	hub, err := subnet.DialRPC(ctx, *hubRPC)
	if err != nil {
		return err
	}
	defer hub.Close()

	sid, rcpt, err := subnet.RegisterSubnet(ctx, hub, privKey, regAddr, info, committeeRoot, bounty)
	if err != nil {
		return err
	}
	fmt.Printf("Registered Connected Chain on BunkerNet Hub (chainId=%s)\n", hub.ChainID.String())
	fmt.Printf("  Chain / Target ID: 0x%04X\n", sid)
	fmt.Printf("  Name:              %s (%s)\n", info.Name, info.AlgFamily)
	fmt.Printf("  Registry:          %s\n", regAddr.Hex())
	fmt.Printf("  CommitteeRoot:     %s\n", committeeRoot.Hex())
	fmt.Printf("  Verifier Size:     %d bytes\n", len(info.VerifyQCBin))
	fmt.Printf("  Tx Hash:           %s (block %s)\n", rcpt.TxHash.Hex(), rcpt.BlockNumber.String())
	return nil
}

func formatWeiBPQ(w *big.Int) string {
	if w == nil || w.Sign() == 0 {
		return "0 BPQ"
	}
	oneBPQ := new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
	whole := new(big.Int).Quo(w, oneBPQ)
	return whole.String() + " BPQ"
}

func cmdScorecard(args []string) error {
	fs := flag.NewFlagSet("scorecard", flag.ExitOnError)
	hubRPC := fs.String("hub-rpc", DefaultHubRPC, "BunkerNet Hub Web3 RPC URL")
	registryHex := fs.String("registry", "auto", "LightClientRegistry contract address (default: auto-discover on Chain 4691)")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	regAddr, err := resolveRegistryAddress(*registryHex, *hubRPC)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	hub, err := subnet.DialRPC(ctx, *hubRPC)
	if err != nil {
		return err
	}
	defer hub.Close()

	entries, err := subnet.FetchScorecard(ctx, hub, regAddr)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(entries)
	}

	fmt.Printf("BunkerNet Hub Live Connected-Chain Scorecard (chainId=%s, registry=%s, chains=%d)\n",
		hub.ChainID.String(), regAddr.Hex(), len(entries))
	fmt.Println(strings.Repeat("-", 108))
	fmt.Printf("%-8s %-22s %-24s %-12s %-7s %-6s %-9s %-11s %-10s\n",
		"ID", "NAME", "ALG FAMILY", "STATUS", "HEIGHT", "CPs", "QC(B)", "RV64_GAS", "BOUNTY")
	fmt.Println(strings.Repeat("-", 108))
	for _, e := range entries {
		fmt.Printf("0x%04X   %-22s %-24s %-12s %-7d %-6d %-9d %-11d %s\n",
			e.SubnetID, e.Name, e.AlgFamily, e.Status, e.FinalizedHeight,
			e.TotalCheckpoints, e.LastQCBytes, e.LastVerifyGas, formatWeiBPQ(e.BountyBalance))
	}
	return nil
}
