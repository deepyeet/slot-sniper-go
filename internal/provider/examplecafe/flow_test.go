package examplecafe

import (
	"testing"

	"slot-sniper/internal/flow"
)

func TestExampleCafeFlowGraphPassesAll8SiteChangeMutationClasses(t *testing.T) {
	g := FlowGraph()
	if err := g.Validate(); err != nil {
		t.Fatalf("cafe flow graph invalid: %v", err)
	}
	for _, st := range g.States {
		if st.Level != flow.LevelHypothesis {
			t.Fatalf("state %s level %s, want hypothesis (0 verified)", st.ID, st.Level)
		}
	}
	rep := flow.RunSiteChangeMutations(g, FlowFixtures())
	if !rep.OK() {
		t.Fatalf("mutation failures: %+v", rep.Failures)
	}
	if rep.BenignOK == 0 || rep.BenignOK != rep.BenignAll {
		t.Fatalf("benign negative control: %d/%d", rep.BenignOK, rep.BenignAll)
	}
	if len(rep.ByClass) != 8 {
		t.Fatalf("mutation classes covered: %v", rep.ByClass)
	}
}
