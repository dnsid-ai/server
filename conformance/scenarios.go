package conformance

// Scenarios returns a fresh catalog of every scenario. Each call builds new
// scenarios so the state their steps share through closures starts empty.
func Scenarios() []*Scenario {
	return []*Scenario{
		serverHealth(),
	}
}
