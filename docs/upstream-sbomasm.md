# Draft upstream issue

**Title**  CycloneDX assembly collapses scoped and unscoped npm packages with the same short name and version

**Tested revision**  sbomasm 2.1.3, commit `ec861eedc240d4292e5d7929403499d318be4631`, Windows x64.

### Steps to reproduce

Use the synthetic [a.json](../examples/phase14/a.json) and [b.json](../examples/phase14/b.json) as local inputs.

```text
sbomasm assemble -n aggregate -v 1.0.0 -t application -e 1.6 -o merged.json -f a.json b.json
```

### Expected result

Both `pkg:npm/%40jest/expect@1.0.0` and `pkg:npm/expect@1.0.0` remain present. The first depends on the second.

### Observed result

The process succeeds. Only the scoped coordinate remains, and its dependency points back to itself. Reversing component order changes which coordinate survives. The collision also occurs in assembly and hierarchical modes. Different version and type controls retain both packages.

The [component lookup](https://github.com/interlynk-io/sbomasm/blob/ec861eedc240d4292e5d7929403499d318be4631/pkg/assemble/cdx/uniq_comp_service.go#L49-L76) appears to disregard the group and PURL when reusing the first component ID. Could the merge check for conflicting canonical PURLs and preserve namespace when constructing a fallback key?

A regression test can check both distinct PURLs and the directed edge in both orders. We can share the [synthetic test matrix](../validation/phase14-namespace.json). No private project data is required.

---

Maintainer note for SBOMGuard. This draft has not been submitted. Check the upstream issue tracker and current release before filing. Attach the two synthetic documents and replace repository-relative links with stable URLs.
