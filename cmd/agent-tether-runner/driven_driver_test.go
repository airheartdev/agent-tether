package main

// drivenCodex and drivenDriver write the frames a driver asks for as soon as it
// asks, for tests of the drivers that have no session loop.
type drivenCodex struct {
	*codexSessionDriver
	writer *cliWriter
}

func newDrivenCodex(model string, native bool, cwd string, w *cliWriter) *drivenCodex {
	limits := turnQueueLimits{items: w.maxItems, bytes: w.maxBytes}
	return &drivenCodex{codexSessionDriver: newCodexSessionDriver(model, native, cwd, limits), writer: w}
}

func writeFrames(d cliSessionDriver, w *cliWriter) error {
	for _, f := range d.TakeFrames() {
		if err := w.Enqueue(f); err != nil {
			return err
		}
	}
	return nil
}

func (d *drivenCodex) Start(parts []string) error {
	if err := d.codexSessionDriver.Start(parts); err != nil {
		return err
	}
	return writeFrames(d.codexSessionDriver, d.writer)
}

func (d *drivenCodex) SendMessage(id int, parts []string, clean bool) error {
	if err := d.codexSessionDriver.SendMessage(id, parts, clean); err != nil {
		return err
	}
	return writeFrames(d.codexSessionDriver, d.writer)
}

func (d *drivenCodex) HandleStdoutLine(raw []byte) (turnStep, error) {
	step, err := d.codexSessionDriver.HandleStdoutLine(raw)
	if err != nil {
		return step, err
	}
	return step, writeFrames(d.codexSessionDriver, d.writer)
}

type drivenDriver struct {
	cliSessionDriver
	writer *cliWriter
}

func newDrivenSeededDriver(family, model, cwd string, w *cliWriter, seed string) *drivenDriver {
	limits := turnQueueLimits{items: w.maxItems, bytes: w.maxBytes}
	return &drivenDriver{cliSessionDriver: newSeededCLISessionDriver(family, model, false, cwd, limits, seed), writer: w}
}

func (d *drivenDriver) Start(parts []string) error {
	if err := d.cliSessionDriver.Start(parts); err != nil {
		return err
	}
	return writeFrames(d.cliSessionDriver, d.writer)
}

func (d *drivenDriver) SendMessage(id int, parts []string, clean bool) error {
	if err := d.cliSessionDriver.SendMessage(id, parts, clean); err != nil {
		return err
	}
	return writeFrames(d.cliSessionDriver, d.writer)
}

func (d *drivenDriver) HandleStdoutLine(raw []byte) (turnStep, error) {
	step, err := d.cliSessionDriver.HandleStdoutLine(raw)
	if err != nil {
		return step, err
	}
	return step, writeFrames(d.cliSessionDriver, d.writer)
}
