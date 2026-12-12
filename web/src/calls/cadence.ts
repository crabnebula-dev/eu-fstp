// The programme call cadence in words (design 03, open calls: "There are
// no open calls right now. Calls open {cadence}."). The cadence is an
// open token (P-06 in the programme spec): a usual one has catalogue
// words, and any other is shown as its words without underscores.

/** The usual cadences, each with words in the call catalogue. */
export const USUAL_CADENCES: readonly string[] = ["monthly", "quarterly", "twice_yearly", "yearly"];

/** The words of `token`: a catalogue id for a usual cadence, or plain text. */
export function cadencePhrase(token: string): { readonly id: string } | { readonly text: string } {
  if (USUAL_CADENCES.includes(token)) return { id: `calls.cadence.${token}` };
  return { text: token.replace(/[_-]+/g, " ").trim() };
}
