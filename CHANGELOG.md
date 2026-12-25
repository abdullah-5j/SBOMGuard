# Release notes

## 1.0.0

Compare two CycloneDX 1.6 JSON inventories with a merged inventory using the Rust CLI or library. The verifier links each finding to the relevant declarations. Use `--json` for CI or `--html` for review.

- **Migration from RC7.** JSON v5 moves `provides_changed` to SG013. SG010–SG012 describe repeated rows, conflicting rows and repeated targets. Check report version and finding kind before filtering by code.
- Graph and assembly can verify some repeated npm and Python declarations while leaving build identity unresolved. Assembly accepts specific changes to wrapper metadata and empty leaf declarations.
- A default Review returns zero. Start by inspecting reports. Graph and assembly each caught all 1,200 controlled mutations but blocked 718 and 322 of 720 actual merger outputs respectively.
- [Final holdout](docs/phase-25.md) and [paper](paper/SBOMGuard-1.0.0.pdf). The verifier is unchanged from RC10. Reports and policy decisions matched in all 2,280 cases.

## 0.1.0-rc.10 (unreleased)

[Phase 24](docs/phase-24.md) lets a repeated, versioned PyPI library support an isolated file root when every copy has identical incoming and outgoing declarations and the original inventory and links survive. This also lets the graph policies verify interchangeable Python copies without choosing a build.

Assembly mode now accepts a distinct unreferenced metadata application above a flat union when all source rows survive. An empty leaf list may lose its field. A missing row or an added root dependency still blocks this exception. Plain strict mode and the v5 report format are unchanged.

## 0.1.0-rc.9 (unreleased)

The [graph and assembly policies](docs/phase-22.md) can compare repeated npm libraries using distinct installation paths within one source. They also permit an identical single contextual candidate after independently checking the declarations. Identity uncertainty remains visible in the report. Default behavior, plain `--strict`, report v5 and the matching rules are unchanged.

## 0.1.0-rc.8 (unreleased)

The [declaration checks](docs/phase-21.md) group identical dependency rows (SG010), flag differing explicit target sets for review (SG011), and locate repeated targets in one list (SG012). Repeated targets now survive parsing so the graph can still be compared. Verification rejects sources with declaration findings. Inspect each source to see all affected paths.

**JSON report v5 migration.** The existing `provides_changed` finding moves from SG011 to SG013. Update code filters before adopting RC8. Consumers reading both versions should match the finding kind or the pair of report version and code. The Rust `Finding` enum has three additional variants.

## Phase 15 evaluation of frozen RC7

Added the [150-project holdout](docs/phase-15.md), public audit, [preprint](paper/SBOMGuard-RC7.pdf), GitHub templates and software citation. The evaluated executable and Rust implementation are unchanged. The scoring compatibility correction is documented in the [replay guide](validation/phase15-replay.md).

## 0.1.0-rc.7

[Phase 14](docs/phase-14.md) handles split RPM epochs and adds path evidence for previously isolated file roots. JSON v4 adds optional `provenance.isolated_inventory`. Rust callers using struct literals or exhaustive matches should account for that field and `Policy::StrictAssembly`. Graph policy recognizes verified two-root wrappers. Assembly policy additionally allows omission of empty leaf lists in such wrappers. Bare strict behavior is unchanged. Includes a [minimal npm scope collision](docs/sbomasm-namespace.md) and a replay on known cases. Unsigned evaluation release.

## 0.1.0-rc.6

The [Phase 13 release](docs/phase-13.md) adds `--strict=graph` and a Rust policy decision API. The optional policy retains the Review verdict and explains exceptions in text, HTML and the JSON decision object. Default and bare strict reports matched RC5 across all 945 paired cases. This is an unsigned evaluation release.

## 0.1.0-rc.5

[Phase 12](docs/phase-12.md) adds evidence for a root that gains a version, lost paths to absent components, changed direct neighborhoods and matching Debian epoch declarations. Component placement and exit policy are unchanged. Direct-link reports may include additional SG008 and SG009 diagnostics. JSON version 4 includes optional `provenance.version_support`. Rust callers constructing `ProvenanceCheck` literals must provide that field.

This unsigned evaluation build recovered 510 additional relationships across 106 of 945 previously studied cases. See the [replay guide](validation/phase12-replay.md).

## 0.1.0-rc.4

[Phase 10](docs/phase-10.md) adds a root-scoped comparison of reachable versioned PURLs. JSON report version 4 adds optional module provenance, supporting paths from the other input and supplemental direct PURL changes. Rust users constructing public report structs should account for the new fields. Existing build assignments and exit policy are unchanged.

The paired replay identified all 7,678 audited reachability changes across 274 scorable real outputs. Duplicate IDs excluded 34 outputs. Both candidates detected the same 1,000 controlled mutations. This is a local, unsigned evaluation release.

## 0.1.0-rc.3

The [context resolver](docs/phase-07.md) accepts unique compatible matches backed by a normalized PURL and matching root role, ancestry or digest. JSON report version 3 distinguishes contextual and operator-supplied matches. The new `--mapping` option accepts an independent assignment file. Rust consumers matching all variants of `MatchStatus` must handle `Contextual` and `Supplied`.

The paired replay improved from 32 to 34 exact detections out of 36 without supplied mappings. All 14 clean merges avoided a hard finding. The Windows build is unsigned.

## 0.1.0-rc.2

Partial reconciliation preserves evidence outside unresolved graph regions. Terminal and HTML reports show coverage and skipped declarations. The JSON report now uses version 2. A partial report can contain relationships while `edges_checked` is false. The compact Rust report adds `coverage_status`.

The [paired replay](docs/phase-06.md) recorded 32 exact detections in 36 trials and zero hard errors on 14 clean controls. Three planted changes still returned Review without a hard finding. A fourth was detected only as an added link. The Windows build remains unsigned.

## 0.1.0-rc.1

First local release candidate for CycloneDX 1.6 JSON. Includes the Rust library, read-only inspection and two-input merge verification, JSON report version 1, standalone HTML and optional strict review policy.

- Empty and whitespace-only versions retain their original text and contribute no version evidence. A versioned PURL can supply the effective version.
- Candidate lookup uses a version index. Missing versions still participate in partial matches.
- Added public-data replay, controlled changes, CLI benchmarks, locked Windows x64 packaging and a manual artifact workflow.
- Original SBOMGuard code is under MIT.

### Known limitations

Unresolved package identities or invalid output references withhold the direct comparison. In the Phase 05 controlled study, ten deliberately changed merges produced Review without identifying the changed link. Default Review exits 0. Use `--strict` if review should block your pipeline. Check module coverage separately. The reader handles selected fields and does not enforce every schema rule.

The Windows candidate is unsigned. No GitHub or crates.io release has been published by the packaging script.
