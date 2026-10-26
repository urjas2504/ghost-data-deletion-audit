# Evaluation report

## Workflow

Run `python3 code/main.py` to generate the full prediction CSV. Run `python3 code/evaluation/main.py` to compare the agent with the supplied labeled sample answers, execute three synthetic evidence fixtures, and validate the full output file.

## Results

The latest labeled sample run scored **29/32 status decisions correct (90.6%)**. It produced **9/32 exact rows** and **9/32 exact step sequences**. Of 194 aligned step positions (denominator is the larger sequence length per case), 94 were exact (48.5%). Across aligned step objects, 783/945 fields matched (82.9%). This sample is small; these results do not establish accuracy on all 518 required cases.

The latest full output contains 518 rows and passed structural checks for exact case coverage and ordering, valid JSON arrays, consecutive step numbering, and allowed phases. Its status counts were 324 `INCOMPLETE`, 175 `COMPLETE`, and 19 `NOT_APPLICABLE`. No ground truth is provided for these 518 cases, so full-dataset predictive accuracy is unknown.

## Improvements made

- Added macOS Vision/PDFKit OCR for local screenshots and scanned PDFs, plus searchable PDF text extraction where Poppler or `pdfplumber` is available.
- Added current and historical email/phone/hash identity resolution, SQL table/category interpretation, log trace grouping, handover-text parsing, and same-resource state reconciliation at `audit_at`.
- Added policy-aware handling for support attachments/messages, analytics, tombstones, retained security evidence, active connectors, and restore permissions.
- Revised the completion gate after the benchmark showed it incorrectly rejected cases whose cited evidence covered retained records or other relevant copies but lacked a separately linked account lookup. `COMPLETE` now requires at least one check and evidence citations for all checks; evidence-discovery limitations remain.
- Fixed log parsing so records without trace/resource keys do not discard an entire log, decoded embedded JSON in SQL replica rows, classified wrapped resources by their logical system and collection, and prevented OCR records from overriding newer evidence. Added artifact-capture-time filtering so evidence captured after audit_at is not used.
- Added three executable synthetic checks: a non-deletion inquiry returns `NOT_APPLICABLE`; an exposed profile generates a deletion plan; and an active connector generates a disable-flow plan.

## Failures and limits

The 3 incorrect sample status decisions remain concentrated in cases where the evidence does not directly link the person to every relevant resource, especially account-absence proof. The agent does not infer account resource IDs from case numbers or unsupported naming patterns. The less restrictive completion gate improves labeled status accuracy but can miss relevant records when retrieval fails, so evidence discovery remains the main risk. Step-level matching is still weak: only 9 of 32 sample arrays match exactly. Some resource categories and cross-system links remain difficult to infer from heterogeneous evidence, and unstructured evidence can still be missed or misclassified. The full 518-case output should be reviewed as a benchmark submission candidate, not treated as operational proof that deletion is complete.

The agent uses deterministic rules and local OCR, not an LLM. No model calls or model tokens were used.
