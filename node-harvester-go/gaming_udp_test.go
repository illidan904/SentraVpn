package main

import (
	"context"
	"fmt"
	"testing"
)

func TestEvaluateGamingUDPProbesJitterAndLossGate(t *testing.T) {
	// Clean 5/5 probes with low jitter (consecutive diffs: 2, 2, 1, 1 -> avg 1.5 -> rounded 2ms)
	clean := EvaluateGamingUDPProbes([]int{54, 56, 58, 57, 56}, 5, "DE")
	if !clean.GamingReady {
		t.Fatalf("expected clean low-jitter 0%%-loss node to qualify, got %+v", clean)
	}
	if clean.PacketLossPct != 0 || clean.JitterMs > MaxGamingJitterMs || clean.Region != "DE" {
		t.Fatalf("unexpected clean metrics: %+v", clean)
	}

	// Reject high jitter (>20ms consecutive diff) even when 0% loss
	jittery := EvaluateGamingUDPProbes([]int{40, 85, 42, 90, 44}, 5, "DE")
	if jittery.GamingReady {
		t.Fatalf("expected high-jitter node (%dms) to be rejected, got %+v", jittery.JitterMs, jittery)
	}

	// Reject any packet loss (4/5 = 20% loss) even with low ping and 0 jitter
	lossy := EvaluateGamingUDPProbes([]int{45, 45, 45, 45}, 5, "AE")
	if lossy.GamingReady || lossy.PacketLossPct != 20.0 {
		t.Fatalf("expected 20%% packet loss node to be rejected, got %+v", lossy)
	}

	// Reject sanctioned countries
	sanctioned := EvaluateGamingUDPProbes([]int{20, 20, 20, 20, 20}, 5, "IR")
	if sanctioned.GamingReady {
		t.Fatalf("expected sanctioned country IR to be rejected")
	}
}

func TestQualifyGamingUDPNodesPriorityRegionsAndCap(t *testing.T) {
	nodes := []TestedNode{
		{
			Candidate: Candidate{
				Fingerprint: "fp-vless-de",
				Protocol:    "vless",
				Server:      "198.51.100.1",
				Port:        443,
				Outbound:    map[string]any{"type": "vless", "server": "198.51.100.1", "server_port": 443},
			},
			CountryCode:  "DE",
			AvgLatencyMs: 55,
			Passed:       true,
		},
		{
			Candidate: Candidate{
				Fingerprint: "fp-hy2-ae",
				Protocol:    "hysteria2",
				Server:      "198.51.100.2",
				Port:        443,
				Outbound:    map[string]any{"type": "hysteria2", "server": "198.51.100.2", "server_port": 443},
			},
			CountryCode:  "AE",
			AvgLatencyMs: 48,
			Passed:       true,
		},
		{
			Candidate: Candidate{
				Fingerprint: "fp-tuic-de",
				Protocol:    "tuic",
				Server:      "198.51.100.3",
				Port:        443,
				Outbound:    map[string]any{"type": "tuic", "server": "198.51.100.3", "server_port": 443},
			},
			CountryCode:  "DE",
			AvgLatencyMs: 65,
			Passed:       true,
		},
		{
			Candidate: Candidate{
				Fingerprint: "fp-wg-us",
				Protocol:    "wireguard",
				Server:      "198.51.100.4",
				Port:        51820,
				Outbound:    map[string]any{"type": "wireguard", "server": "198.51.100.4", "server_port": 51820},
			},
			CountryCode:  "US",
			AvgLatencyMs: 140,
			Passed:       true,
		},
		{
			Candidate: Candidate{
				Fingerprint: "fp-hy2-jittery",
				Protocol:    "hysteria2",
				Server:      "198.51.100.5",
				Port:        443,
				Outbound:    map[string]any{"type": "hysteria2", "server": "198.51.100.5", "server_port": 443},
			},
			CountryCode:  "TR",
			AvgLatencyMs: 60,
			Passed:       true,
		},
	}

	prober := func(_ context.Context, node TestedNode, rounds int) ([]int, int) {
		switch node.Fingerprint {
		case "fp-hy2-ae":
			return []int{46, 48, 47, 49, 48}, rounds
		case "fp-tuic-de":
			return []int{64, 66, 65, 65, 66}, rounds
		case "fp-wg-us":
			return []int{138, 140, 141, 139, 140}, rounds
		case "fp-hy2-jittery":
			return []int{35, 95, 40, 92, 38}, rounds
		default:
			return nil, rounds
		}
	}

	updated, count := QualifyGamingUDPNodesWithProber(context.Background(), nodes, prober)
	if count != 3 {
		t.Fatalf("expected 3 qualified gaming UDP nodes (AE hy2, DE tuic, US wg), got %d", count)
	}

	byFP := make(map[string]TestedNode, len(updated))
	for _, n := range updated {
		byFP[n.Fingerprint] = n
	}

	if byFP["fp-vless-de"].IsGamingUDP {
		t.Fatalf("TCP VLESS node must never be marked as gaming UDP")
	}
	if !byFP["fp-hy2-ae"].IsGamingUDP || byFP["fp-hy2-ae"].GamingRegion != "AE" {
		t.Fatalf("expected AE hysteria2 node to qualify for gaming UDP: %+v", byFP["fp-hy2-ae"])
	}
	if !byFP["fp-tuic-de"].IsGamingUDP || byFP["fp-tuic-de"].GamingRegion != "DE" {
		t.Fatalf("expected DE tuic node to qualify for gaming UDP: %+v", byFP["fp-tuic-de"])
	}
	if byFP["fp-hy2-jittery"].IsGamingUDP {
		t.Fatalf("high-jitter TR hysteria2 node must NOT qualify for gaming UDP")
	}

	// Verify BuildSyncPayload forwards gaming UDP fields cleanly
	payload := BuildSyncPayload(updated)
	foundGaming := 0
	for _, item := range payload.Nodes {
		if item.IsGamingUDP {
			foundGaming++
			if item.GamingRegion == "" {
				t.Fatalf("sync payload missing gaming_region for %s", item.FingerprintSHA256)
			}
		}
	}
	if foundGaming != 3 {
		t.Fatalf("expected 3 gaming UDP nodes in sync payload, got %d", foundGaming)
	}
}

func TestQualifyGamingUDPNodesRespects30NodeCapAndRegionPriority(t *testing.T) {
	nodes := make([]TestedNode, 0, 40)
	// 20 US nodes + 20 DE/AE priority nodes = 40 total UDP candidates
	for i := 0; i < 20; i++ {
		nodes = append(nodes, TestedNode{
			Candidate: Candidate{
				Fingerprint: fmt.Sprintf("fp-us-%d", i),
				Protocol:    "hysteria2",
				Server:      fmt.Sprintf("198.51.100.%d", i+10),
				Port:        443,
				Outbound:    map[string]any{"type": "hysteria2", "server": fmt.Sprintf("198.51.100.%d", i+10), "server_port": 443},
			},
			CountryCode:  "US",
			AvgLatencyMs: 90 + i,
			Passed:       true,
		})
	}
	for i := 0; i < 20; i++ {
		cc := "DE"
		if i%2 == 1 {
			cc = "AE"
		}
		nodes = append(nodes, TestedNode{
			Candidate: Candidate{
				Fingerprint: fmt.Sprintf("fp-prio-%d", i),
				Protocol:    "tuic",
				Server:      fmt.Sprintf("203.0.113.%d", i+10),
				Port:        443,
				Outbound:    map[string]any{"type": "tuic", "server": fmt.Sprintf("203.0.113.%d", i+10), "server_port": 443},
			},
			CountryCode:  cc,
			AvgLatencyMs: 55 + i,
			Passed:       true,
		})
	}

	prober := func(_ context.Context, node TestedNode, rounds int) ([]int, int) {
		p := node.AvgLatencyMs
		return []int{p, p + 1, p, p + 1, p}, rounds
	}

	updated, count := QualifyGamingUDPNodesWithProber(context.Background(), nodes, prober)
	if count != MaxGamingUDPNodes {
		t.Fatalf("expected cap at %d gaming UDP nodes, got %d", MaxGamingUDPNodes, count)
	}

	prioSelected := 0
	for _, n := range updated {
		if n.IsGamingUDP {
			if _, isPrio := GamingRegionPriority(n.GamingRegion); isPrio {
				prioSelected++
			}
		}
	}
	if prioSelected != 20 {
		t.Fatalf("expected all 20 priority-region (DE/AE) nodes to be selected before US nodes, got %d", prioSelected)
	}
}
