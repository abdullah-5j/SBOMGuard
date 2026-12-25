"""Render the final A4 study after checking its public ledger."""
import json
from pathlib import Path
import sys

from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import Paragraph

home = Path(__file__).resolve().parent
validation = home.parent / "validation"
sys.path.insert(0, str(validation))
from audit25 import audit

audit()
data = json.loads((validation / "phase25-results.json").read_bytes())
controlled, real = data["controls"], data["real"]
assert [x["events"]["tp"] for x in (controlled, real)] == [7254, 26]
assert all(x["events"]["fp"] == x["events"]["fn"] == 0 for x in (controlled, real))
assert [real[x]["all"] for x in ("default", "strict", "graph", "assembly")] == [20, 720, 718, 322]
assert controlled["assignments"] == 477893 and real["real_checkable"] == 220692
assert controlled["wrong"] == real["real_conflicts"] == 0

w, h = A4
left = 70
width = w - 2 * left
pdf = Canvas(str(home / "SBOMGuard-1.0.0.pdf"), pagesize=A4, invariant=True)
pdf.setTitle("Do dependency paths survive an SBOM merge? A holdout study of SBOMGuard")
pdf.setAuthor("Muhammad Abdullah")
y = h - 67


def para(text, font="Times-Roman", size=12.5, leading=17.8, after=10, center=False):
    global y
    style = ParagraphStyle("text", fontName=font, fontSize=size, leading=leading,
                           alignment=TA_CENTER if center else TA_LEFT, splitLongWords=False)
    block = Paragraph(text, style)
    _, used = block.wrap(width, h)
    y -= used
    block.drawOn(pdf, left, y)
    y -= after


def head(title):
    global y
    y -= 5
    para(title, "Times-Bold", 15, 19, 7)


def page():
    global y
    print("Page", pdf.getPageNumber(), "remaining", round(y))
    if y < 40:
        raise ValueError("Reflow page")
    pdf.showPage()
    y = h - 67


def diagram():
    global y
    pdf.setLineWidth(.7)
    for offset, name, package in ((0, "Source inventories", 0), (241, "Merged inventory", 1)):
        x = left + offset
        pdf.setFont("Times-Bold", 11.5)
        pdf.drawString(x, y - 13, name)
        for i, app in enumerate(["Checkout", "Catalog"]):
            row = y - 36 - 24 * i
            pdf.setFont("Times-Roman", 11.8)
            pdf.drawString(x, row, app)
            pdf.drawString(x + 78, row, "transport")
            for start, end in [(51, 72)] + ([(125, 146)] if i == package else []):
                pdf.line(x + start, row + 3, x + end, row + 3)
                for dy in (-2.5, 2.5):
                    pdf.line(x + end - 4, row + 3 + dy, x + end, row + 3)
            if i == package:
                pdf.setFont("Times-Italic", 11.8)
                pdf.drawString(x + 152, row, "receipt")
    y -= 74


para("Do dependency paths survive<br/>an SBOM merge?", "Times-Bold", 25, 28, 10, True)
para("A holdout study of SBOMGuard", "Times-Italic", 15, 19, 12, True)
para("Muhammad Abdullah<br/>25 December 2026", size=12, leading=16, after=20, center=True)
head("Abstract")
para("A software bill of materials (SBOM) can retain every listed package after a merge while attributing a dependency to the wrong application. I evaluated a frozen version of SBOMGuard on 100 previously unused projects. Across 1,200 controlled mutations it identified all 7,254 labelled changes in reachability. It raised no path alerts on 360 controls. Three merger tools produced 720 outputs, of which 20 contained a total of 26 lost paths. The verifier reported all 26 without an extra path alert.")
para("These results support the use of the verifier to investigate declared dependencies. They offer weaker support for automatic rejection of merges. Of 700 merger outputs with unchanged reachability, 698 failed the strict graph policy. The distinction matters when a team must decide which findings merit manual review.")
head("1   Research question")
para("Can the verifier identify the application that gained or lost access to a package on projects withheld from development? A second question concerns the cost of requiring enough evidence to accept a merge automatically.")
diagram()
para("<i>Figure 1.</i> The two copies of transport belong to different applications. Moving a single outgoing edge preserves the package list and link count. Checkout loses access to receipt and Catalog gains it. This example is illustrative.", size=11, leading=14.5)
para("The distinction in Figure 1 motivates a comparison rooted at each application. A single inventory difference would miss both changes. Conversely, losing one route to a package leaves reachability intact if another route survives.")
page()

head("2   Study design")
para("An earlier evaluation of release candidate 9 (RC9) missed five gains. Three affected files shared a Python inventory containing two declarations of the same library. RC10 could compare the repeated declarations without assigning them to particular builds. The original cases informed that change. I therefore excluded them from the final evaluation [1].")
head("2.1   Selection and separation")
para("I recorded the RC10 source and executable hashes and a protocol before sampling [2]. I searched public GitHub repositories with 30 to 149 stars, excluding forks and archived projects. I compared candidates with 3,247 recorded project names, 2,100 repository identifiers, 1,418 file fingerprints and 20,967 document hashes. A new project could still share dependencies with an earlier one.")
para("Of 338 candidates, 202 returned an HTTP 404 during collection, 26 had too few reachable packages and ten fell outside the graph size criteria. The 100 selected projects comprised 35 Go, 30 Rust, 20 Python and 15 npm repositories. I used manifest and lockfile pairs to generate 73 inventories with Trivy 0.70.0, 12 with Syft 1.29.0 and 15 with CycloneDX npm 4.1.1.")
para("The inventories contained 15,789 component and root records and 31,721 links. Each had a resolvable root, at most 650 records and at least two links. I allowed isolated Syft file roots. I excluded services, nested source components, dangling references and provides relationships.")
head("2.2   Construction of cases")
para("Two waves of 50 projects yielded 120 distinct pairs drawn across ecosystems. Sixty projects appeared twice and 40 appeared three times. Each pair produced two cuts to incoming edges, two component removals, three gains and three combined changes. Three controls preserved reachability through a clean union, an assembly wrapper or a competing disconnected copy.")
para("I also merged each pair in flat and hierarchical modes with CycloneDX CLI 0.33.1, sbomasm 2.1.3 and cdx-ev 1.2.8. I sealed the input and output hashes, labels and evaluation code before running RC10. No result from this sample was used to change the verifier or its policies.")
para("The batch runner used the frozen Rust library. For three prespecified pairs I also ran the Windows executable on every case under four policies. All 228 invocations agreed with the batch reports and exit decisions.")
page()

head("3   Measurement and results")
para("For each source application I compared the sets of reachable versioned package URLs before and after the merge [3, 4]. A traversal of the merged document stopped at the other application’s root. Two algorithms had to agree, one following an adjacency list and one repeatedly scanning dependency rows. Each event combined the source, the direction of change and the full normalised package URL. Alternative routes to one destination counted once.")
para("I counted a reported event as correct only if its label matched and checked the supporting links against the documents. Precision is the proportion of reported events that match the labels. Recall is the proportion of labels recovered. Both were 100% for the mutations and for the actual mergers. All 2,280 cases were scorable.")
para("<b>Table 1.</b> Path events and policy failures by case type. The last two columns count files.", size=11, leading=14, after=6)
pdf.setLineWidth(.6)
for i, row in enumerate([("Case type", "Files", "Events", "Missed", "Extra", "Graph", "Assembly"),
                         ("Mutations", "1,200", "7,254", "0", "0", "1,200", "1,200"),
                         ("Controls", "360", "0", "0", "0", "120", "120"),
                         ("Merger outputs", "720", "26", "0", "0", "718", "322")]):
    if i in (0, 1):
        pdf.line(left, y, w-left, y)
    y -= 15
    pdf.setFont("Times-Bold" if not i else "Times-Roman", 11.5)
    pdf.drawString(left+3, y, row[0])
    for dx, value in zip([140, 201, 263, 315, 374, width-3], row[1:]):
        pdf.drawRightString(left+dx, y, value)
    y -= 6
pdf.line(left, y, w-left, y)
y -= 13
head("3.1   What the merger outputs show")
para("The mutations produced 4,188 gains and 3,066 losses. All 26 events in actual merger outputs were losses. The same ten pairs were affected in both sbomasm modes. The destinations were retry (12), http-cache-semantics (6), expect (4) and send (4). In pair 69, for example, the opendive application originally reached retry 0.12.0. The merged inventory omitted that component. The counts include repetitions across pairs and modes.")
para("As a post-study check, I reloaded the archived documents into SQLite and used recursive queries to compute reachability. The resulting events agreed with both the sealed labels and the reports in every case. This check reused the labelled roots and package URL normalisation.")
head("3.2   What the identity checks show")
para("Of 491,127 controlled source occurrences, the verifier selected a target for 477,893. All selected references agreed with the planted identifiers. The remaining 13,234 included deliberate removals and unresolved identities. For real outputs, 220,692 selections agreed with unique raw metadata signatures. This check shares fields with the verifier and provides no evidence about the bytes of a build.")
page()

head("4   Interpreting a failed check")
para("A path finding describes a change in reachability. An exit code reflects the amount of evidence required to accept a merge. The default policy blocked 669 mutations. The other 531 received a review verdict and a zero exit code despite their path findings. Plain strict mode blocked every case, including all clean unions.")
para("Graph and assembly modes both blocked all 1,200 mutations and the 120 controls with competing copies. They allowed every clean union and wrapper. With actual merger outputs, graph mode blocked 718 files and assembly mode blocked 322. Both blocked the 20 files with path losses.")
para("The difference of 396 files came from 276 verified wrappers and 120 flat assemblies. Assembly mode permits specific changes to empty leaf declarations or assembly metadata. CycloneDX distinguishes an omitted dependency record from an explicit empty list [3]. A reviewer should check whether those assumptions fit the producer before adopting this policy.")
head("4.1   Limits of the evidence")
para("I ran the study myself. The holdout separates evaluation data from development data, but the study has no external replication. Selection favoured small inventories with usable root and dependency information. Pairs shared projects, generators and transitive packages. The 7,280 observed events therefore cannot be treated as independent trials or used to guarantee performance on another population.")
para("The labels describe declared reachability. They cannot establish which packages were installed, whether a vulnerability could be exploited or whether the original inventory was complete. The version-only 1.0.0 build reproduced every RC10 batch report and policy decision. I recommend starting with report review and measuring local rejection rates before enforcing an exit policy.")
para("The public ledger supports an offline recount [2]. The original files remain in a local archive. Project URLs refer to moving branches, so readers who fetch them again should compare their hashes before attempting a replication.")
head("References")
base = "https://github.com/abdullah-5j/SBOMGuard/blob/main/"
refs = [("Muhammad Abdullah. Repeated Python components and the RC10 replay. Phase 24.", base+"docs/phase-24.md"),
        ("Muhammad Abdullah. Phase 25 protocol, case ledger and audit instructions.", base+"validation/phase25-replay.md"),
        ("OWASP Foundation. CycloneDX v1.6 JSON reference. Dependencies.", "https://cyclonedx.org/docs/1.6/json/"),
        ("Ecma International. ECMA-427. Package URL specification.", "https://ecma-international.org/publications-and-standards/standards/ecma-427/")]
for n, (text, url) in enumerate(refs, 1):
    para(f'[{n}] <link href="{url}" color="#1d4059">{text}</link>', size=11, leading=14, after=5)
page()
pdf.save()
