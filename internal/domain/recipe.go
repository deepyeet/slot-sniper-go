package domain

// RecipeAction is one step of a compile-down recipe. It lives in
// domain (state.RecipeAction is an alias) so both the proposing
// agent tier and the verifying store can compute the recipe hash
// without importing each other.
type RecipeAction struct {
	Kind         string `json:"kind"` // "navigate" | "click" | "input" | "submit"
	EndpointName string `json:"endpoint_name"`
	Selector     string `json:"selector,omitempty"`
}

// ComputeRecipeHash is the canonical compile-down recipe hash:
// SHA-256 over the domain-separated JSON of (action_key, steps),
// excluding the hash field itself. The agent stamps it (never
// trusting a harness-supplied hash); the store recomputes and
// verifies it. Formula unchanged from its original store home, so
// existing recipe hashes remain valid.
func ComputeRecipeHash(actionKey string, steps []RecipeAction) string {
	return canonicalHash("slot-sniper/compile-recipe/v1", struct {
		ActionKey string         `json:"action_key"`
		Steps     []RecipeAction `json:"steps"`
	}{actionKey, steps})
}
