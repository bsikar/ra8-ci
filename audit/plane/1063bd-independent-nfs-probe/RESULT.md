# Independent NFS probe review: REVISE

Candidate BC exact seal `a0bde58b95d24c205c9bdcd3b5b812ab4250421f119326602c25511dc88603cd` verified before and after. Ten candidate files, 120 dependency files and eight preserved primary references match. Candidate and predecessors were not edited. Original AW/AX match the accepted BA baseline and remain UNKNOWN.

All four requested isolated bytecode-free suites passed: Windows normal/optimized each discovered 18, passed 17 and explicitly skipped one Linux/root fixture; Linux/root normal/optimized each passed all 18 inside private network/mount namespaces. Commands and full inert logs are retained.

Pure-policy fixture verdict: REVISE. Independent controls rejected a failed unit despite ActiveState=active and rejected a STOPPED middleware state. However, `postconditions` accepts the otherwise valid target record with `anonuid=0,anongid=0` added alongside `root_squash`. This permits root squashing to numeric root and does not prove the intended target mapping security. The required options and forbidden flags check does not constrain anonymous identity options. The same result occurs under optimization. No NAS behavior is inferred from this inert control.

Additional synthetic parser weaknesses: `admit_existing` accepts contradictory squash flags; `unit_health` accepts duplicate conflicting status tokens. These are pure-policy adversarial records; production exportfs/systemctl emission of contradictory records has not been established.

Actual pre-operation installed compatibility: NOT ATTEMPTED because the source/control acceptance gate failed. Zero SSH attempts, NAS writes, staging, Context construction, mutations, service actions or reloads. No retry or cleanup. AP/AS/AZ/BC dependency bytes were verified locally; no live snapshot/qualification or AV handoff consumption occurred because the prerequisite gate did not open.

Export/reload execution, post-reload continuity, PVE share access, backup protocol/restore and CI readiness remain unproved. Export WITHHELD; topology DESIGN_ONLY. This report grants no operation authority.
