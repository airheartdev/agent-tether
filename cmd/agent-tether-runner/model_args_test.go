package main

import (
	"testing"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestResolveCodexModelArgsDirect(t *testing.T) {
	p, _, err := tether.LoadPolicy("codex")
	require.NoError(t, err)

	// Default launch preserves the built-in policy's pinned gpt-4.1 flag.
	preserved, preservedModel := tether.ResolveCodexModelArgs(p.Args, "o4-mini", false, false)
	require.Contains(t, preserved, "gpt-4.1")
	require.NotContains(t, preserved, "o4-mini")
	require.Equal(t, "gpt-4.1", preservedModel)

	// Explicit neutral launch replaces the pinned -m flag with Input.Model.
	neutral, neutralModel := tether.ResolveCodexModelArgs(p.Args, "o4-mini", true, false)
	require.Contains(t, neutral, "o4-mini")
	require.NotContains(t, neutral, "gpt-4.1")
	require.Equal(t, "o4-mini", neutralModel)

	// Inline --model={{MODEL}}/-m={{MODEL}} and split -m/--model {{MODEL}} are substituted even when overridePinned=false.
	inline, inlineModel := tether.ResolveCodexModelArgs([]string{"exec", "--model={{MODEL}}"}, "gpt-5", false, false)
	require.Equal(t, []string{"exec", "--model=gpt-5"}, inline)
	require.Equal(t, "gpt-5", inlineModel)
	inlineNeutral, inlineNeutralModel := tether.ResolveCodexModelArgs([]string{"exec", "--model={{MODEL}}"}, "gpt-5", true, false)
	require.Equal(t, []string{"exec", "--model=gpt-5"}, inlineNeutral)
	require.Equal(t, "gpt-5", inlineNeutralModel)

	splitShort, splitShortModel := tether.ResolveCodexModelArgs([]string{"exec", "-m", "{{MODEL}}", "--json"}, "gpt-5", false, false)
	require.Equal(t, []string{"exec", "-m", "gpt-5", "--json"}, splitShort)
	require.Equal(t, "gpt-5", splitShortModel)
	splitShortNeutral, splitShortNeutralModel := tether.ResolveCodexModelArgs([]string{"exec", "-m", "{{MODEL}}", "--json"}, "gpt-5", true, false)
	require.Equal(t, []string{"exec", "-m", "gpt-5", "--json"}, splitShortNeutral)
	require.Equal(t, "gpt-5", splitShortNeutralModel)

	splitLong, splitLongModel := tether.ResolveCodexModelArgs([]string{"exec", "--model", "{{MODEL}}", "--json"}, "gpt-5", false, false)
	require.Equal(t, []string{"exec", "--model", "gpt-5", "--json"}, splitLong)
	require.Equal(t, "gpt-5", splitLongModel)
	splitLongNeutral, splitLongNeutralModel := tether.ResolveCodexModelArgs([]string{"exec", "--model", "{{MODEL}}", "--json"}, "gpt-5", true, false)
	require.Equal(t, []string{"exec", "--model", "gpt-5", "--json"}, splitLongNeutral)
	require.Equal(t, "gpt-5", splitLongNeutralModel)

	// Partial model templates resolve both the flag argument and the returned wire model.
	splitPartial, splitPartialModel := tether.ResolveCodexModelArgs([]string{"exec", "-m", "openai/{{MODEL}}"}, "gpt-5", false, false)
	require.Equal(t, []string{"exec", "-m", "openai/gpt-5"}, splitPartial)
	require.Equal(t, "openai/gpt-5", splitPartialModel)
	splitPartialLong, splitPartialLongModel := tether.ResolveCodexModelArgs([]string{"exec", "--model", "openai/{{MODEL}}"}, "gpt-5", false, false)
	require.Equal(t, []string{"exec", "--model", "openai/gpt-5"}, splitPartialLong)
	require.Equal(t, "openai/gpt-5", splitPartialLongModel)
	inlinePartial, inlinePartialModel := tether.ResolveCodexModelArgs([]string{"exec", "--model=openai/{{MODEL}}"}, "gpt-5", false, false)
	require.Equal(t, []string{"exec", "--model=openai/gpt-5"}, inlinePartial)
	require.Equal(t, "openai/gpt-5", inlinePartialModel)
	shortEqPartial, shortEqPartialModel := tether.ResolveCodexModelArgs([]string{"exec", "-m=openai/{{MODEL}}"}, "gpt-5", false, false)
	require.Equal(t, []string{"exec", "-m=openai/gpt-5"}, shortEqPartial)
	require.Equal(t, "openai/gpt-5", shortEqPartialModel)

	// Exact wire-model overrides replace partial templates completely.
	exactPartial, exactPartialModel := tether.ResolveCodexModelArgs([]string{"exec", "-m", "openai/{{MODEL}}"}, "wire-override", true, true)
	require.Equal(t, []string{"exec", "-m", "wire-override"}, exactPartial)
	require.Equal(t, "wire-override", exactPartialModel)

	// Explicitly pinned policy args preserve their pinned model unless overridePinned=true.
	pinned, pinnedModel := tether.ResolveCodexModelArgs([]string{"exec", "-m", "fixed-model", "--json"}, "o4-mini", false, false)
	require.Equal(t, []string{"exec", "-m", "fixed-model", "--json"}, pinned)
	require.Equal(t, "fixed-model", pinnedModel)
	pinnedLong, pinnedLongModel := tether.ResolveCodexModelArgs([]string{"exec", "--model", "fixed-model", "--json"}, "o4-mini", false, false)
	require.Equal(t, []string{"exec", "--model", "fixed-model", "--json"}, pinnedLong)
	require.Equal(t, "fixed-model", pinnedLongModel)
	overridden, overriddenModel := tether.ResolveCodexModelArgs([]string{"exec", "-m", "fixed-model", "--json"}, "o4-mini", true, false)
	require.Equal(t, []string{"exec", "-m", "o4-mini", "--json"}, overridden)
	require.Equal(t, "o4-mini", overriddenModel)
	overriddenLong, overriddenLongModel := tether.ResolveCodexModelArgs([]string{"exec", "--model", "fixed-model", "--json"}, "o4-mini", true, false)
	require.Equal(t, []string{"exec", "--model", "o4-mini", "--json"}, overriddenLong)
	require.Equal(t, "o4-mini", overriddenLongModel)
	overriddenEq, overriddenEqModel := tether.ResolveCodexModelArgs([]string{"exec", "--model=fixed-model", "--json"}, "o4-mini", true, false)
	require.Equal(t, []string{"exec", "--model=o4-mini", "--json"}, overriddenEq)
	require.Equal(t, "o4-mini", overriddenEqModel)

	// Policies without any model flag append -m <model>, even when an unrelated argument contains {{MODEL}}.
	noFlag, noFlagModel := tether.ResolveCodexModelArgs([]string{"exec", "--json"}, "gpt-5", false, false)
	require.Equal(t, []string{"exec", "--json", "-m", "gpt-5"}, noFlag)
	require.Equal(t, "gpt-5", noFlagModel)

	unrelatedNoFlag, unrelatedNoFlagModel := tether.ResolveCodexModelArgs([]string{"exec", "--tag={{MODEL}}", "--json"}, "gpt-5", false, false)
	require.Equal(t, []string{"exec", "--tag=gpt-5", "--json", "-m", "gpt-5"}, unrelatedNoFlag)
	require.Equal(t, "gpt-5", unrelatedNoFlagModel)
}
