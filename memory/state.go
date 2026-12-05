package memory

// The memory backend keeps everything in process memory: its generation
// counter, like its keys, lasts only as long as the process.

// Generation returns the credential generation counter.
func (m *Mem) Generation() (uint64, error) {
	m.genMu.Lock()
	defer m.genMu.Unlock()
	return m.generation, nil
}

// NextGeneration increments the generation counter.
func (m *Mem) NextGeneration() (uint64, error) {
	m.genMu.Lock()
	defer m.genMu.Unlock()
	m.generation++
	return m.generation, nil
}

// LegacyRetired reports whether a reset retired legacy credentials.
func (m *Mem) LegacyRetired() (bool, error) {
	m.genMu.Lock()
	defer m.genMu.Unlock()
	return m.legacyRetired, nil
}

// RetireLegacy retires legacy credentials.
func (m *Mem) RetireLegacy() error {
	m.genMu.Lock()
	defer m.genMu.Unlock()
	m.legacyRetired = true
	return nil
}
