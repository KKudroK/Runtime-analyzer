"""Render the Go 1.27 Core analysis map as a clean monochrome PNG."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deps"))
from PIL import Image, ImageDraw, ImageFont


W, H = 2300, 1540
BG, INK, MID, PALE, LIGHT = "#ffffff", "#151515", "#6b6b6b", "#f3f3f3", "#d8d8d8"
image = Image.new("RGB", (W, H), BG)
draw = ImageDraw.Draw(image)
regular = r"C:\Windows\Fonts\malgun.ttf"
bold = r"C:\Windows\Fonts\malgunbd.ttf"


def font(size, heavy=False):
    return ImageFont.truetype(bold if heavy else regular, size)


def center_text(lines, area, size=27, heavy=False, color=INK, spacing=7):
    if isinstance(lines, str):
        lines = [lines]
    f = font(size, heavy)
    sizes = [draw.textbbox((0, 0), line, font=f) for line in lines]
    heights = [box[3] - box[1] for box in sizes]
    total = sum(heights) + spacing * (len(lines) - 1)
    y = (area[1] + area[3] - total) / 2
    for line, box, height in zip(lines, sizes, heights):
        x = (area[0] + area[2] - (box[2] - box[0])) / 2
        draw.text((x, y - box[1]), line, font=f, fill=color)
        y += height + spacing


def box(x, y, w, h, lines, *, planned=False, size=26, heavy=False):
    edge = MID if planned else INK
    draw.rounded_rectangle((x, y, x + w, y + h), radius=18,
                           fill=BG if not planned else PALE,
                           outline=edge, width=3)
    center_text(lines, (x+12, y+9, x+w-12, y+h-9), size, heavy,
                MID if planned else INK)


def line(points, *, planned=False, width=4):
    color = MID if planned else INK
    for (x1, y1), (x2, y2) in zip(points, points[1:]):
        if not planned:
            draw.line((x1, y1, x2, y2), fill=color, width=width, joint="curve")
        else:
            length = max(abs(x2-x1), abs(y2-y1))
            if length:
                for k in range(0, int(length), 19):
                    a, b = k / length, min(k+10, length) / length
                    draw.line((x1+(x2-x1)*a, y1+(y2-y1)*a,
                               x1+(x2-x1)*b, y1+(y2-y1)*b),
                              fill=color, width=width)


def arrow(points, *, planned=False, width=4):
    line(points, planned=planned, width=width)
    (x1, y1), (x2, y2) = points[-2:]
    if y2 > y1:
        tri = [(x2, y2), (x2-9, y2-15), (x2+9, y2-15)]
    elif y2 < y1:
        tri = [(x2, y2), (x2-9, y2+15), (x2+9, y2+15)]
    elif x2 > x1:
        tri = [(x2, y2), (x2-15, y2-9), (x2-15, y2+9)]
    else:
        tri = [(x2, y2), (x2+15, y2-9), (x2+15, y2+9)]
    draw.polygon(tri, fill=MID if planned else INK)


draw.text((100, 62), "Go 1.27.3 Core 분석 경로", font=font(48, True), fill=INK)
draw.text((102, 124), "PodDump 입력에서 근거 JSON까지 — 구조체를 따라가는 실제 순서", font=font(27), fill=MID)
line([(100, 184), (2200, 184)], width=2)
line([(1510, 112), (1580, 112)], width=5)
draw.text((1593, 98), "구현됨", font=font(22), fill=INK)
line([(1730, 112), (1800, 112)], planned=True, width=5)
draw.text((1813, 98), "다음 구현", font=font(22), fill=MID)

box(100, 224, 570, 98, ["ELF Core + PodDump manifest", "PT_LOAD / NT_PRSTATUS / 수집 범위"], size=26)
box(865, 224, 570, 98, ["buildinfo → Go 1.27.3 프로파일", "GOOS / GOARCH / GOAMD64 확인"], size=26)
box(1630, 224, 570, 98, ["pcHeader ↔ moduledata 검증", "text / ftab / types / itab 범위"], size=26)
arrow([(670, 273), (850, 273)])
arrow([(1435, 273), (1615, 273)])

for x, label, detail in [
    (100, "1  코드·함수 색인", "코어의 명령 바이트까지"),
    (865, "2  타입·힙", "값의 모양과 할당 상태"),
    (1630, "3  실행·자원", "현재 문맥과 연결 대상"),
]:
    draw.rounded_rectangle((x, 373, x+570, 430), radius=13, fill=INK)
    draw.text((x+25, 384), label, font=font(27, True), fill=BG)
    draw.text((x+315, 391), detail, font=font(20), fill=BG)

cols = [100, 865, 1630]
ys = [470, 588, 706, 824, 942]
h = 90
nodes = [
    [
        (["pcHeader → pclntable"], False),
        (["ftab: entryoff + moduledata.text", "함수 PC와 다음 PC"], False),
        (["_func → 이름 / 파일 / 줄 / PC 자료"], False),
        (["저장된 코드 바이트 → 직접 CALL", "호출 지점별 VA·Core 오프셋"], False),
        (["FUNCDATA 인라인 트리", "간접 CALL / 클로저 해석"], True),
    ],
    [
        (["moduledata.types / typedesclen", "itaboffset / itabsize"], False),
        (["타입 설명자 / itab / 필드 오프셋"], True),
        (["runtime.mheap_ → arenas → mspan"], True),
        (["freeindex + allocBits → 슬롯", "할당 / 빈 슬롯 / 판정 보류"], True),
        (["largeType / 512B 초과 헤더", "작은 객체는 typed edge로 추정"], True),
    ],
    [
        (["runtime.allgs → g", "goid / status / waitreason"], True),
        (["g.sched / syscallpc / stack", "저장된 PC·SP와 스택 경계"], True),
        (["스택 복귀 PC → _func / inline", "프레임과 코드 연결"], True),
        (["프레임 인자·지역값 → 객체", "실제 값·참조 경로"], True),
        (["exec.Cmd / netFD / bufio", "hchan / sudog / 미완료 작업"], True),
    ],
]
for col, x in enumerate(cols):
    for row, (label, planned) in enumerate(nodes[col]):
        box(x, ys[row], 570, h, label, planned=planned, size=25)
        if row:
            arrow([(x+285, ys[row-1]+h), (x+285, ys[row]-12)],
                  planned=planned or nodes[col][row-1][1], width=4)

# The two cross-lane joins are operational dependencies, not time arrows.
arrow([(1435, 744), (1530, 744), (1530, 865), (1620, 865)], planned=True, width=3)
draw.rounded_rectangle((1435, 765, 1570, 807), radius=9, fill=BG)
center_text("객체 → 값", (1435, 765, 1570, 807), 19, color=MID)
arrow([(1630, 865), (1530, 865), (1530, 1000), (1445, 1000)], planned=True, width=3)

for x in (385, 1150, 1915):
    arrow([(x, 1032), (x, 1093)], planned=True)

# Current direct-CALL evidence reaches JSON without passing through the
# planned inline/indirect-CALL decoder.
arrow([(100, 869), (64, 869), (64, 1168), (350, 1168)], width=4)

box(360, 1105, 1580, 126,
    ["근거 JSON  |  노드·관계  +  VA·Core 오프셋·해시  +  프로세스별 수집 시각",
     "구조 검증 / 할당 상태 / 실행 연결 / 결과 확인을 별도 축으로 기록"],
    size=28, heavy=False)
arrow([(1150, 1231), (1150, 1294)], planned=True)
box(550, 1305, 1200, 105,
    ["LiME 대조: task → fd → socket / PID namespace·시작 시각 일치",
     "Core와 LiME의 시차·누락을 기록하고, 맞는 관계만 결과로 올림"],
    planned=True, size=27)
draw.text((100, 1472), "실선은 현재 코드로 검증한 경로. 점선은 구조표·원본 검증과 함께 추가할 경로.",
          font=font(25), fill=MID)

output = Path(__file__).resolve().parent / "diagrams" / "go127_core_evidence_pipeline.png"
output.parent.mkdir(parents=True, exist_ok=True)
image.save(output, optimize=True)
print(output)
