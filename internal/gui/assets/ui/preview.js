// SPDX-License-Identifier: AGPL-3.0-only
// A switch for a visual review only: when true, a section ticked on and a list entry added start from the example data of the schema, so a reviewer sees what
// the data looks like. It is false in every released build (a test fails if it is not). The examples are always shown as hints in the empty fields.
export const PREFILL_EXAMPLES = false;
