# Final unresolved-items register packet schema

`final-unresolved-items-packet.schema.json` is the strict coordination format for M4 task 8.5. It binds, at one exact source freeze:

- G-23 exact-hash founder approval, including independent review before approval and the separate coding-authorization act;
- positive and intended-mutant closure evidence for prerequisites `0.5`, `0.6`, `6.11`, `7.5`, `8.1`, `8.2`, `8.3`, and `8.4`;
- NH-11 evidence-coordinate provenance, distinguishing immutable object hash, repository commit/path, generated replacement text, extracted line range, unavailable original, and live mutable reference;
- one hash-pinned final unresolved-items register with owner, gate, evidence hash, founder dependency, explicit open/refused state, named closing evidence or decision, invalidation rule, and startup/profile refusal evidence for every row.

A live mutable reference is parseable only so it can be explicitly refused; it is never acceptable final evidence. Content equality or present bytes do not establish provenance, environment, or ancestry. An unavailable original remains unavailable, and downstream claims may use only reproducible replacement evidence. Narrative consensus is not closure evidence.

Real packets are immutable evidence about exact Git commit/tree objects. They belong outside the source tree or in immutable evidence archives and must not be committed back into the tree they pin. Only this schema and explanation are committed.

Successful verification means the register evidence is complete, exact-hash bound, independently reviewed, and fail closed. It does not close any unresolved item, waive any gate, authorize deployment or public release, or qualify a dependent claim.
