package domain

// CaptchaState is the internal, per-episode control state of one
// contiguous captcha gate (PLAN.md Rev 8 amendment,
// docs/CAPTCHA.md §2). A second episode is a new instance
// starting at CaptchaDetected; there is no transition back to
// detected from a terminal state.
//
// CaptchaState is saga-memory only and is never serialized as
// durable evidence (the journaled solve_captcha step attempts are
// the evidence). It is therefore a config/control enum, not an
// outcome enum: decoding is closed-reject, so an unrecognized
// value is an error rather than a tolerant decode to the unknown
// sentinel. CaptchaUnknown exists so an unclassifiable in-memory
// state still has a typed value that routes to a human pause; it
// is a valid member of the closed set, distinct from an invalid
// cast, whose String is "<invalid>".
type CaptchaState string

const (
	CaptchaDetected          CaptchaState = "detected"
	CaptchaAIAttempting      CaptchaState = "ai_attempting"
	CaptchaAIClearedVerified CaptchaState = "ai_cleared_verified"
	CaptchaAIExhausted       CaptchaState = "ai_exhausted"
	CaptchaHumanPause        CaptchaState = "human_pause"
	CaptchaUnknown           CaptchaState = "unknown"
)

// AllCaptchaStates returns every valid CaptchaState in declaration
// order, as a fresh copy.
func AllCaptchaStates() []CaptchaState {
	return []CaptchaState{
		CaptchaDetected,
		CaptchaAIAttempting,
		CaptchaAIClearedVerified,
		CaptchaAIExhausted,
		CaptchaHumanPause,
		CaptchaUnknown,
	}
}

func (s CaptchaState) Validate() error {
	return validateClosed("CaptchaState", s, AllCaptchaStates())
}

func (s CaptchaState) String() string {
	return stringClosed(s, AllCaptchaStates())
}

func (s CaptchaState) MarshalJSON() ([]byte, error) {
	return marshalClosed("CaptchaState", s, AllCaptchaStates())
}

// UnmarshalJSON is closed-reject (see the type doc): unknown,
// empty, null, and non-string values are errors, and on error *s
// is left unchanged.
func (s *CaptchaState) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("CaptchaState", data, s, AllCaptchaStates())
}

func (s CaptchaState) MarshalText() ([]byte, error) {
	return marshalTextClosed("CaptchaState", s, AllCaptchaStates())
}

func (s *CaptchaState) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("CaptchaState", text, s, AllCaptchaStates())
}

// CanTransition reports whether the episode may move from s to
// next. The table is exhaustive; everything not listed — including
// any transition from or to an invalid value — is illegal and the
// caller must route to a human pause (fail closed).
//
//	detected      -> ai_attempting, human_pause
//	ai_attempting -> ai_attempting (retry within budget),
//	                 ai_cleared_verified, ai_exhausted, human_pause
//	ai_exhausted  -> human_pause
//	unknown       -> human_pause
//	ai_cleared_verified, human_pause -> (terminal for the episode)
func (s CaptchaState) CanTransition(next CaptchaState) bool {
	if s.Validate() != nil || next.Validate() != nil {
		return false
	}
	switch s {
	case CaptchaDetected:
		return next == CaptchaAIAttempting || next == CaptchaHumanPause
	case CaptchaAIAttempting:
		switch next {
		case CaptchaAIAttempting, CaptchaAIClearedVerified,
			CaptchaAIExhausted, CaptchaHumanPause:
			return true
		default:
			return false
		}
	case CaptchaAIExhausted, CaptchaUnknown:
		return next == CaptchaHumanPause
	default:
		// CaptchaAIClearedVerified and CaptchaHumanPause are
		// terminal for the episode.
		return false
	}
}

// IsTerminal reports whether the episode has reached a state with
// no outgoing transitions (cleared-and-verified or human pause).
// An invalid value is not terminal: it is unclassifiable and must
// route to a human, not be treated as finished.
func (s CaptchaState) IsTerminal() bool {
	return s == CaptchaAIClearedVerified || s == CaptchaHumanPause
}
