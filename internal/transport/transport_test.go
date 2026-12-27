package transport

import (
	"errors"
	"testing"
)

func TestNormalizePeerIdentityBlanksTaggedLogin(t *testing.T) {
	// O9: a tagged node's WhoIs LoginName is "tagged-devices";
	// copying it through would grant owner to every tagged node.
	tagged := NormalizePeerIdentity(PeerIdentity{
		NodeID:    "exec-1",
		UserLogin: "tagged-devices",
		Tags:      []string{TagExec},
	})
	if tagged.UserLogin != "" {
		t.Fatalf("tagged UserLogin = %q, want blank", tagged.UserLogin)
	}

	// Any login on a tagged node is blanked, not just the literal.
	taggedRealLogin := NormalizePeerIdentity(PeerIdentity{
		NodeID:    "exec-1",
		UserLogin: "owner@example.invalid",
		Tags:      []string{TagExec},
	})
	if taggedRealLogin.UserLogin != "" {
		t.Fatalf("tagged UserLogin = %q, want blank", taggedRealLogin.UserLogin)
	}

	// The literal is blanked even untagged: it can never be a real
	// user login, so fail closed.
	untaggedLiteral := NormalizePeerIdentity(PeerIdentity{
		NodeID:    "node-1",
		UserLogin: "Tagged-Devices",
	})
	if untaggedLiteral.UserLogin != "" {
		t.Fatalf("untagged tagged-devices UserLogin = %q, want blank", untaggedLiteral.UserLogin)
	}

	// A genuine untagged owner device keeps its login.
	owner := NormalizePeerIdentity(PeerIdentity{
		NodeID:    "owner-1",
		UserLogin: "owner@example.invalid",
	})
	if owner.UserLogin != "owner@example.invalid" {
		t.Fatalf("owner UserLogin = %q, want preserved", owner.UserLogin)
	}
}

func TestNormalizePeerIdentityDoesNotMutateInput(t *testing.T) {
	raw := PeerIdentity{
		NodeID:    "exec-1",
		UserLogin: "tagged-devices",
		Tags:      []string{TagExec},
	}
	out := NormalizePeerIdentity(raw)
	out.Tags[0] = TagCoord
	if raw.Tags[0] != TagExec {
		t.Fatalf("input Tags mutated: %v", raw.Tags)
	}
	if raw.UserLogin != "tagged-devices" {
		t.Fatalf("input UserLogin mutated: %q", raw.UserLogin)
	}
}

func TestVerifyCoordPeer(t *testing.T) {
	coord := PeerIdentity{NodeID: "coord-1", NodeName: "ss-coord", Tags: []string{TagCoord}}

	if err := VerifyCoordPeer(coord, "", ""); err != nil {
		t.Fatalf("tag-only verify of real coordinator: %v", err)
	}
	if err := VerifyCoordPeer(coord, TagCoord, "coord-1"); err != nil {
		t.Fatalf("pinned verify of real coordinator: %v", err)
	}

	// Impostor with the right hostname but an executor tag (O7).
	impostorTag := PeerIdentity{NodeID: "exec-9", NodeName: "ss-coord", Tags: []string{TagExec}}
	if err := VerifyCoordPeer(impostorTag, "", ""); !errors.Is(err, ErrImpostorCoordinator) {
		t.Fatalf("impostor tag err = %v, want ErrImpostorCoordinator", err)
	}

	// Impostor with the coordinator tag but the wrong StableID,
	// caught only when pinned.
	impostorID := PeerIdentity{NodeID: "coord-2", NodeName: "ss-coord", Tags: []string{TagCoord}}
	if err := VerifyCoordPeer(impostorID, "", "coord-1"); !errors.Is(err, ErrImpostorCoordinator) {
		t.Fatalf("impostor StableID err = %v, want ErrImpostorCoordinator", err)
	}
	if err := VerifyCoordPeer(impostorID, "", ""); err != nil {
		t.Fatalf("unpinned verify should accept any tag:r-ss-coord node: %v", err)
	}

	// Untagged node and empty NodeID fail closed. An empty expected
	// tag means tag:r-ss-coord, never "no check".
	untagged := PeerIdentity{NodeID: "owner-1", NodeName: "ss-coord", UserLogin: "owner@example.invalid"}
	if err := VerifyCoordPeer(untagged, "", ""); !errors.Is(err, ErrImpostorCoordinator) {
		t.Fatalf("untagged err = %v, want ErrImpostorCoordinator", err)
	}
	noID := PeerIdentity{NodeName: "ss-coord", Tags: []string{TagCoord}}
	if err := VerifyCoordPeer(noID, "", ""); !errors.Is(err, ErrImpostorCoordinator) {
		t.Fatalf("empty NodeID err = %v, want ErrImpostorCoordinator", err)
	}
}

func TestPeerIdentityCloneAndHasTag(t *testing.T) {
	p := PeerIdentity{NodeID: "exec-1", Tags: []string{TagExec}}
	clone := p.Clone()
	clone.Tags[0] = TagCoord
	if p.Tags[0] != TagExec {
		t.Fatalf("Clone shares Tags backing array: %v", p.Tags)
	}
	if !p.HasTag(TagExec) || p.HasTag(TagCoord) || p.HasTag("tag:p-ss-exec-2") {
		t.Fatalf("HasTag mismatch for %v", p.Tags)
	}
	var zero PeerIdentity
	if zero.HasTag(TagExec) {
		t.Fatal("zero identity must have no tags")
	}
	if zero.Clone().Tags != nil {
		t.Fatal("Clone of nil Tags must stay nil")
	}
}
