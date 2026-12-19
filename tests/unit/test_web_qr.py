"""``mtpanel.web.qr``: QR codes as base64 SVG data URIs."""

from __future__ import annotations

import base64
import re
import xml.etree.ElementTree as ET

import pytest

from mtpanel.web.qr import MAX_SCALE, MAX_TEXT_LEN, QUIET_ZONE, qr_svg_data_uri

LINK = (
    "https://t.me/proxy?server=proxy.example.com&port=443"
    "&secret=ee00112233445566778899aabbccddeeff7777772e6578616d706c652e636f6d"
)
PREFIX = "data:image/svg+xml;base64,"
SVG_NS = "{http://www.w3.org/2000/svg}"


def svg_of(uri: str) -> str:
    assert uri.startswith(PREFIX)
    return base64.b64decode(uri[len(PREFIX) :], validate=True).decode("utf-8")


def parse(uri: str) -> ET.Element:
    return ET.fromstring(svg_of(uri))  # noqa: S314  (our own generated SVG)


def test_returns_a_base64_svg_data_uri() -> None:
    uri = qr_svg_data_uri(LINK)
    assert uri.startswith(PREFIX)
    assert re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", uri[len(PREFIX) :])
    assert svg_of(uri).lstrip().startswith("<svg")


def test_the_svg_is_well_formed_and_sized_by_scale() -> None:
    root = parse(qr_svg_data_uri(LINK, scale=6))
    assert root.tag == f"{SVG_NS}svg"
    width, height = int(root.attrib["width"]), int(root.attrib["height"])
    assert width == height
    assert width % 6 == 0
    modules = width // 6 - 2 * QUIET_ZONE
    assert modules in range(21, 178, 4)  # 21 + 4 * (version - 1) for versions 1..40


def test_quiet_zone_is_four_modules_and_colours_are_black_on_white() -> None:
    svg = svg_of(qr_svg_data_uri(LINK, scale=1))
    root = ET.fromstring(svg)  # noqa: S314
    side = int(root.attrib["width"])
    first_row = re.search(r'class="qrline"[^>]*\bd="M(\d+) (\d+(?:\.\d+)?)', svg)
    assert first_row is not None
    assert int(first_row.group(1)) == QUIET_ZONE  # nothing is drawn inside the quiet zone
    assert side >= 2 * QUIET_ZONE + 21
    assert 'fill="#fff"' in svg or 'fill="#ffffff"' in svg
    assert 'stroke="#000"' in svg or 'stroke="#000000"' in svg


def test_the_quiet_zone_is_light_on_every_side() -> None:
    """Rasterise the path data and check the four border bands are empty."""
    svg = svg_of(qr_svg_data_uri(LINK, scale=1))
    root = ET.fromstring(svg)  # noqa: S314
    side = int(root.attrib["width"])
    dark: set[tuple[int, int]] = set()
    for path in root.iter(f"{SVG_NS}path"):
        if path.attrib.get("class") != "qrline":
            continue
        x = y = 0.0
        for command, args in re.findall(r"([MmHhVvZz])([^MmHhVvZz]*)", path.attrib["d"]):
            numbers = [float(n) for n in re.findall(r"-?\d+(?:\.\d+)?", args)]
            if command == "M":
                x, y = numbers[0], numbers[1]
            elif command == "m":
                x, y = x + numbers[0], y + numbers[1]
            elif command == "h":
                for column in range(int(x), int(x + numbers[0])):
                    dark.add((column, int(y)))
                x += numbers[0]
            elif command == "H":
                for column in range(int(x), int(numbers[0])):
                    dark.add((column, int(y)))
                x = numbers[0]
    assert dark, "no modules found"
    for column, row in dark:
        assert QUIET_ZONE <= column < side - QUIET_ZONE
        assert QUIET_ZONE <= row < side - QUIET_ZONE


def test_it_is_deterministic() -> None:
    assert qr_svg_data_uri(LINK) == qr_svg_data_uri(LINK)
    assert qr_svg_data_uri(LINK, scale=3) == qr_svg_data_uri(LINK, scale=3)


def test_different_input_gives_different_output() -> None:
    assert qr_svg_data_uri(LINK) != qr_svg_data_uri(LINK.replace("proxy.example", "proxy.exemple"))
    assert qr_svg_data_uri("a") != qr_svg_data_uri("b")


def test_scale_changes_the_pixel_size_only() -> None:
    small = parse(qr_svg_data_uri(LINK, scale=2))
    large = parse(qr_svg_data_uri(LINK, scale=8))
    assert int(large.attrib["width"]) == 4 * int(small.attrib["width"])


@pytest.mark.parametrize("text", ["", " ", "\n\t  "])
def test_rejects_empty_text(text: str) -> None:
    with pytest.raises(ValueError, match="empty"):
        qr_svg_data_uri(text)


def test_rejects_non_text() -> None:
    with pytest.raises(TypeError):
        qr_svg_data_uri(b"bytes")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        qr_svg_data_uri(None)  # type: ignore[arg-type]


@pytest.mark.parametrize("scale", [0, -1, MAX_SCALE + 1, 10_000])
def test_rejects_scale_out_of_range(scale: int) -> None:
    with pytest.raises(ValueError, match="scale"):
        qr_svg_data_uri(LINK, scale=scale)


@pytest.mark.parametrize("scale", [True, 1.5, "6"])
def test_rejects_a_scale_that_is_not_an_integer(scale: object) -> None:
    with pytest.raises(ValueError, match="scale"):
        qr_svg_data_uri(LINK, scale=scale)  # type: ignore[arg-type]


def test_size_bounds() -> None:
    smallest = svg_of(qr_svg_data_uri("a", scale=1))
    largest = svg_of(qr_svg_data_uri("x" * MAX_TEXT_LEN, scale=MAX_SCALE))
    assert len(smallest) < 2_000
    assert len(largest) < 600_000  # the largest accepted text at the largest scale stays bounded
    with pytest.raises(ValueError, match="longer"):
        qr_svg_data_uri("x" * (MAX_TEXT_LEN + 1))


def test_a_tiny_text_is_a_full_qr_code_not_a_micro_qr() -> None:
    root = parse(qr_svg_data_uri("1", scale=1))
    side = int(root.attrib["width"])
    assert side - 2 * QUIET_ZONE >= 21  # QR version 1; a Micro QR would be 11..17 modules


def test_the_svg_has_no_script_or_external_references() -> None:
    svg = svg_of(qr_svg_data_uri('"><script>alert(1)</script>' + LINK))
    lowered = svg.lower()
    assert "<script" not in lowered
    assert "javascript:" not in lowered
    assert "onload" not in lowered
    assert "<foreignobject" not in lowered
    assert "<image" not in lowered
    assert "href" not in lowered
    assert "<!doctype" not in lowered
    assert "<!entity" not in lowered
    # the text is encoded into modules, never copied into the markup
    assert "alert" not in lowered


def test_the_text_itself_is_not_in_the_svg() -> None:
    svg = svg_of(qr_svg_data_uri(LINK))
    assert "t.me" not in svg
    assert "00112233445566778899aabbccddeeff" not in svg


def test_non_ascii_text_works() -> None:
    uri = qr_svg_data_uri("Привет, мир — QR")
    assert parse(uri).tag == f"{SVG_NS}svg"
