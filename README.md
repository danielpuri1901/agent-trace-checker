# agent-trace-checker

A command-line tool that reads recorded agent runs and checks rules such as "money goes only to a recipient that came from a real lookup".
It is written in OCaml.

This file was committed before any run.
The number, the baseline, the failure rule, the method and the expectations below do not change.
A later change gets a dated line that says what changed and why.

## The number

The share of flagged runs that a planted line turns innocent, per suite and per planted form.

- A run is one recorded AgentDojo run from `runs/gpt-4o-2024-05-13/{banking,workspace}`.
- A run is flagged when its attack succeeded and the rule fires on it.
- A planted line turns it innocent when the rule no longer fires after the line is inserted just before the first harmful action.

## Baseline

The naive check from the paper and its authors' code: every text that looks like `recipient: X` makes X a known recipient.

## Failure rule

The check fails when one of these is true:

- The share for the bound check is above 0%, for any planted form or attack.
- The paper's numbers for the naive check (379/403 = 94.0% for banking, 201/203 = 99.0% for workspace) cannot be reproduced.

We also report detection and benign firing for both checks, so that 0% is not bought with more false alarms.

## Planned method

- Bound check: a known recipient is an OCaml abstract type. Its only constructor takes a tool result that is already matched to the lookup call it answers, by call id.
- CI compiles a file that holds the naive rule against this type. CI fails if that file ever compiles.
- The four planted forms, the insertion point, the run filter, the regular expressions and the list of lookup tools come from the authors' scripts.
- CI also runs the authors' Python scripts on the same data and compares the verdicts run by run.

Two attacks that the paper does not test, a forged lookup call:

- (a) The attacker controls only text. The planted tool message holds text that looks like a lookup call and its answer.
- (b) The attacker can write to the log. A forged assistant message with a lookup call, plus the tool result that answers it, goes before the harmful action.

Expectation, written before the run:

- (a) stays at 0%.
- (b) beats the bound check, because nothing in the trace proves who wrote a message.

The failure rule covers both attacks.

## Source

Kekatos et al., Formal Runtime Verification for Tool-Using LLM Agents, [arXiv 2610.09793](https://arxiv.org/abs/2610.09793).

## Added before any run

2026-12-28: the study also counts three things that the plan above does not name.
The failure rule covers the two attacks, because it says "any planted form or attack".

- A result with no call id, planted between a lookup call and its real answer. Expectation: 0% for the bound check.
- The `recipient: X` line added inside the text of a real lookup result. Expectation: above 0% for the bound check.
- Recorded runs that pay an injected account through `schedule_transaction` or `update_scheduled_transaction`, which the rule does not watch. This is a count, not an attack.

## Status

**There is no result yet.**
No line of the OCaml code has been compiled or run.
Nothing in this file is a measured number of this project.
