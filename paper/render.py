"""Typeset the independent A4 preprint after auditing the published evidence."""
from pathlib import Path
import sys

from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import Paragraph

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "validation"))
from audit15 import check

cohort, cases, results = check()
stats = results["overall"]
ev = stats["events"]
modes = results["mode"]
examples = {r["file"]:r for r in cases if r["pair"] == 3}
assert examples["p003-03-loss.json"]["tp"] == 1
assert examples["p003-04-removal.json"]["codes"]["SG003"] == 1
assert (ev["tp"], ev["fp"], ev["fn"]) == (11883, 0, 0)
assert sum(row["context_selections"] for row in cases) == 108
blocked_clean = [r for r in cases if r["mode"] == "clean" and r["graph"]]
assert len(blocked_clean) == 82 and sum(r["context_selections"] > 0 for r in blocked_clean) == 9

W, H = A4
LEFT = 72
WIDTH = W - 2*LEFT
TITLE = "Do dependency paths survive an SBOM merge?"
pdf = Canvas(str(ROOT/"SBOMGuard-RC7.pdf"), pagesize=A4, invariant=1, lang="en-GB")
pdf.setTitle(TITLE)
pdf.setAuthor("Muhammad Abdullah")
pdf.setSubject("Verifying dependency paths and component identity with SBOMGuard RC7")
pdf.setKeywords("CycloneDX, SBOM, dependency graph, software supply chain, Verox")

y = 0


def page(key, title):
    global y
    y = H - 65
    pdf.bookmarkPage(key)
    pdf.addOutlineEntry(title, key)


def paragraph(content, size=12.3, lead=17.1, gap=9, inset=0, align=TA_JUSTIFY,
              face="Times-Roman", hanging=0):
    global y
    style = ParagraphStyle("report",fontName=face,fontSize=size,leading=lead,
                           alignment=align,allowWidows=0,allowOrphans=0,
                           leftIndent=hanging,firstLineIndent=-hanging,
                           uriWasteReduce=0.15,splitLongWords=0)
    p = Paragraph(content,style)
    height = p.wrap(WIDTH-2*inset,H)[1]
    y -= height
    p.drawOn(pdf,LEFT+inset,y)
    y -= gap


def centre(content,size,lead,gap,face="Times-Roman"):
    paragraph(content,size,lead,gap,align=TA_CENTER,face=face)


def heading(title):
    global y
    if y < H-66:
        y -= 6
    paragraph(title,15.5,19,9,align=TA_LEFT,face="Times-Bold")


def finish():
    print("Space below text (pt)", round(y+9))
    if y+9 < 49:
        raise ValueError("Page exceeds the print area")
    pdf.showPage()


def policy_table():
    global y
    paragraph("<b>Table 1.</b> Outputs for which the policy would stop the build",11.5,15,5,align=TA_LEFT)
    columns = (0,196,279,353,448)
    def rule(weight):
        pdf.setLineWidth(weight)
        pdf.line(LEFT,y,LEFT+WIDTH,y)
    def row(cells,bold=False):
        global y
        face = "Times-Bold" if bold else "Times-Roman"
        pdf.setFont(face,11.2)
        for j,value in enumerate(cells):
            put = pdf.drawRightString if j else pdf.drawString
            put(LEFT+columns[j],y-14,str(value))
        y -= 20
    rule(.8)
    row(["Policy","Changed","Clean unions","Wrappers","Extra copies"],True)
    rule(.4)
    for field,name in [("default","Default"),("strict","Strict"),("graph","Graph"),("assembly","Assembly")]:
        row([name,f"{stats[field]['positive']:,} / 2,000"]+
            [f"{modes[m][field]['negative']} / 200" for m in ["clean","wrapper","duplicate"]])
    rule(.8)
    y -= 6
    paragraph("<i>Note.</i> Graph and assembly decisions were observed directly. Default and strict decisions were derived from the same verdicts.",10.7,13.8,12,align=TA_LEFT)


page("question","Research question")
y -= 10
centre(TITLE,21.6,26,16,"Times-Bold")
centre("Muhammad Abdullah",14,17,2)
centre("Independent researcher, Verox",11.7,15,24,"Times-Italic")
centre("Abstract",13,16,6,"Times-Bold")
paragraph(
    "When two software bills of materials (SBOMs) are merged, the resulting inventory can retain every package while changing which application depends on it. We tested a fixed version of SBOMGuard, a tool for checking merged inventories, on 150 previously unused projects. Across 200 project pairs, 2,000 controlled edits produced 11,883 gains and losses in the sets of packages reachable from each application. SBOMGuard detected every labelled change and raised no false path alerts in 600 controls. Yet its strict graph policy stopped 82 of 200 clean merges for identity review. This distinction matters for teams deciding whether to use the verifier as a condition of release.",
    11.5,15.6,18,18)
heading("The question a package list cannot answer")
paragraph("In one experiment, two inventories contained the same 549 components. Both listed version 0.1.4 of the Go package <i>github.com/atotto/clipboard</i>. In the first inventory, following the dependencies of the file manager <i>superfile</i> led to that package. In the second, there was no longer a route to it.")
paragraph("The difference was a single link. We had combined the inventories of <i>superfile</i> and the Rust project <i>aichat</i>, then removed the link from the Go module to the clipboard library. A comparison of package lists would have reported no change. A developer asking whether <i>superfile</i> still depended on that library would have received a different answer.")
paragraph("The distinction follows from the way CycloneDX represents dependencies. A component has an identifier within a document. A separate declaration uses those identifiers to say which components depend on others [1]. A merger may legitimately replace the identifiers. The difficulty lies in determining whether it has preserved the relationships they describe.")
paragraph("A path begins at the component that represents the application, called its <i>root</i>. Suppose the application depends on a helper, and the helper depends on a library. The application can reach the library through the helper. If a second route to the library exists, breaking the first route leaves the library reachable. This study counts a loss only when the last route disappears.")
paragraph("How reliably can a verifier recognise a change in the packages reachable from each application when the identifiers have been rewritten? The study examines that question alongside a practical one. How often would the same verifier interrupt a build when those paths had been preserved?")
finish()

page("method","Research design")
heading("Research design")
paragraph("Previous work on SBOM generation has found that tools can disagree about which dependencies to include and how to represent them [2]. We therefore took each generated document as the starting point. The question was whether its declarations survived a merge. Establishing whether the source itself described the installed software correctly would require a different experiment.")
paragraph("We fixed the executable and source hashes of SBOMGuard 0.1.0-rc.7 before selecting projects. Searches of public GitHub repositories supplied 316 candidates for screening. Of these, 132 lacked a requested file at the selected address, 33 failed graph or size criteria and one failed during generation. We checked repository names and available file and inventory hashes against earlier studies [3].")
paragraph("The sample contained 40 Go, 40 Python, 40 Rust and 30 npm projects. Trivy generated 100 inventories, CycloneDX npm generated 30 and Syft generated 20. All used CycloneDX 1.6. We retained the 20 Syft inventories whose document roots had no declared links. These let us test what happens when a previously isolated root acquires a dependency.")
heading("Constructing the comparison")
paragraph("Each of 200 pairs joined projects from different ecosystems. We first combined their components, rewrote the identifiers and changed the component order. We recorded where each original occurrence belonged in the combined document. That record allowed us to check a selected match even when two occurrences described the same package.")
paragraph("For each pair we made ten separate alterations. Two cut links into a package, two removed a package as well, three added a link from the other application and three combined a cut with an addition. A single link can lead to many further packages. Counting the documents alone would conceal partial detection of those downstream changes.")
paragraph("Three further documents per pair preserved the original paths. One was the clean union. A second added an application above the two roots. A third introduced a disconnected copy of a component. This last case tested whether the verifier would commit to a particular occurrence when two appeared identical.")
heading("Establishing the expected result")
paragraph("For each root we followed declared dependencies, stopping at the opposite root. We counted a versioned package URL once per root, however many routes led to it. A breadth-first traversal and a separate repeated scan of the dependency declarations had to agree. We fixed the expected gains and losses before invoking RC7. Both traversals used the same package URL parser.")
finish()

page("findings","Findings")
heading("Findings")
paragraph("The 2,000 altered documents contained 8,381 gains and 3,502 losses. A finding counted as correct only if it identified the source, direction and versioned destination, and the reported chain could be followed in the relevant document. RC7 accounted for all 11,883 changes. No path claims were recorded on the 600 controls. Observed precision and recall were both 100% for this set of interventions.")
paragraph("The clipboard example illustrates what the verifier contributed. In case <i>p003-03-loss</i>, the original path led through the Go module to the clipboard library. RC7 reported the loss of that path and left the document for review. In the companion case, <i>p003-04-removal</i>, we also removed the library. RC7 reported the same lost path and separately identified the missing component [3].")
heading("What happened when identities competed?")
paragraph(f"Of {stats['occurrences']:,} source occurrences, the verifier made {stats['assignments']:,} explicit assignments (96.55%). Every assignment agreed with the recorded placement. The remaining 35,943 occurrences included 400 deliberately removed components. In all 200 cases with an extra disconnected copy, RC7 left the disputed identity unresolved. The absence of incorrect matches must be read alongside those decisions to abstain.")
heading("When would a build stop?")
paragraph("SBOMGuard separates a finding from the decision to stop a build. The default policy allows a review to pass. Strict mode blocks every review. Graph mode can allow an identity review when it can verify that the declarations agree. Assembly mode also tolerates omitted empty lists under a verified wrapper. The wrappers in this experiment retained those lists.")
policy_table()
paragraph("The default policy would have let 784 altered documents through despite reporting a change. Graph mode stopped all of them. It also stopped 82 clean unions and 78 wrappers because component identity still required review. In each case the verifier had correctly reported no change in reachability.")
finish()

page("discussion","Discussion and conclusion")
heading("Discussion")
paragraph("Only nine of the 82 clean unions blocked by graph mode included a match selected using contextual evidence. Relaxing the rule for such matches alone would leave at least 73 clean unions still subject to review.")
paragraph("The clipboard example shows why a finding can be valuable even when a team prefers to keep its builds running. It identifies the declaration to inspect. Recording graph decisions alongside existing builds would let a team measure its own review burden before making the check mandatory.")
heading("Limits of the evidence")
paragraph("The interventions were constructed from real project inventories. A third-party merger may make several changes at once, including changes to names, versions and nesting that were outside this design. The sample excluded containers and favoured projects with usable manifests and flat dependency graphs. Shared dependencies and repository aliases may remain despite the overlap checks.")
paragraph("Fifty projects appeared in two pairs and 100 in three. The ten interventions for each pair began from the same two documents. The 11,883 labelled changes are consequently related observations. They cannot establish a universal error rate for future merges.")
paragraph("The first scoring run stopped because RC7 identified some matches by their location in the document and the scorer expected component objects. We kept the original scorer and resolved each location to a unique reported candidate. A second check followed all 108 such pointers directly in the merged documents. All agreed with the recorded placements. The executable, labels and reports were unchanged [3].")
heading("Conclusion")
paragraph("On these 150 projects, RC7 detected every controlled gain and loss in declared package reachability. The remaining practical question is how to reduce the number of clean merges sent for review without choosing between indistinguishable components. A useful next test would measure that burden on ordinary merges from independent build pipelines.")
heading("References")
for number, entry in enumerate([
    'OWASP Foundation. <link href="https://cyclonedx.org/docs/1.6/json/"><i>CycloneDX v1.6 JSON Reference</i></link>. See the entries for components and dependencies.',
    'Prado, A., Zendra, O., Boinot, P. and Barais, O. (2026). <link href="https://arxiv.org/abs/2609.19920"><i>Mind the Gap: How SBOM Specification Ambiguities Lead to Divergent Software Bills of Materials. An Empirical Tool Study</i></link>. arXiv:2609.19920.',
    'Abdullah, M. <i>SBOMGuard 0.1.0-rc.7, Phase 15</i>. Study protocol, source manifest, case ledger and scoring correction in the accompanying repository. See validation/phase15-replay.md.'
], 1):
    paragraph(f"[{number}]&nbsp;&nbsp;{entry}",10.6,13.6,6,align=TA_LEFT,hanging=17)
finish()
pdf.save()
