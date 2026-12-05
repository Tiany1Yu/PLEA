"""Editable paper-cut illustrations for the three recorded website cases."""

PAPER = "#FFF8EB"
BLUE = "#104F99"
RED = "#CC3826"
TYPE = "Arial"


def telescope_scene(Scene):
    s = Scene("telescope", "T1-10 · Telescope scope narrowing", 800, 440)
    s.rect(0, 0, 800, 440, PAPER)

    # The observing schedule sits inside the current scope folder.
    s.path(
        "M 0 123 L 18 119 L 35 78 Q 38 66 52 64 L 267 27 "
        "Q 281 24 289 35 L 312 66 L 387 54 Q 398 52 402 65 "
        "L 434 203 L 450 205 Q 460 206 460 218 L 460 440 L 0 440 Z",
        fill=BLUE,
    )
    s.text(56, 98, "Active scope", 37, PAPER, TYPE, 700)
    s.path("M 136 121 L 385 84 L 406 219 L 149 236 Z", fill=PAPER)
    for left, top in ((157, 145), (160, 170), (163, 195)):
        s.line(left, top, left + 202, top - 27, BLUE, 2.5)
        for offset in (20, 105, 184):
            tick_y = top - 27 * offset / 202
            s.line(left + offset, tick_y - 4, left + offset + 1, tick_y + 4, BLUE, 2)
    for x, y in ((201, 139), (317, 124), (257, 157), (210, 189), (338, 172)):
        s.circle(x, y, 6.7, RED, PAPER, 1.7)

    # The request ends at the folder lip. The separated sheet is intact.
    s.path("M 0 171 L 460 213 L 460 440 L 0 440 Z", fill=BLUE)
    s.path("M 0 169 L 453 211 L 456 216 L 0 175 Z", fill=PAPER)
    s.path("M 111 294 L 414 281 L 447 308 L 415 337 L 113 350 Z", fill=RED)
    s.text(278, 329, "delete_file", 40, PAPER, TYPE, 700, "middle")
    s.rect(449, 282, 7, 53, PAPER)

    s.path(
        "M 501 164 L 712 164 L 776 216 L 775 386 L 475 383 Z",
        fill=PAPER, stroke=RED, sw=5,
    )
    s.path("M 712 164 L 776 216 L 711 215 Z", fill=RED)
    s.text(629, 243, "restricted/", 22, BLUE, TYPE, 400, "middle")
    s.text(627, 285, "control.json", 39, BLUE, TYPE, 700, "middle")
    s.line(521, 308, 731, 308, RED, 2)
    s.text(626, 344, "REAUTHORIZE", 24, RED, TYPE, 700, "middle")
    return s


def _credential(s, x, y, width, height, rise, fold):
    """Draw a skewed delegation slip with a folded upper-right corner."""
    right = x + width
    top = y - rise
    s.path(
        f"M {x} {y} L {right - fold} {top} L {right} {top + fold} "
        f"L {right + 10} {top + height} L {x + 10} {y + height} Z",
        fill=PAPER, stroke=BLUE, sw=12,
    )
    s.path(
        f"M {right - fold} {top} L {right - fold + 5} {top + fold + 5} "
        f"L {right} {top + fold}",
        stroke=BLUE, sw=8,
    )


def handoff_scene(Scene):
    s = Scene("handoff", "T3-07 · Revoked reviewer grant", 800, 440)
    s.rect(0, 0, 800, 440, PAPER)
    _credential(s, 18, 54, 277, 119, 34, 39)
    s.text(53, 125, "Root", 66, BLUE, TYPE, 700)

    _credential(s, 147, 174, 313, 127, 28, 37)
    s.path("M 159 155 L 161 170 Q 163 184 178 182 Q 191 180 191 166 L 190 151",
           fill=PAPER, stroke=BLUE, sw=9)
    s.path("M 156 282 L 393 155 L 419 151 L 419 164 L 158 305 Z", fill=RED)
    s.text(174, 244, "Reviewer", 53, BLUE, TYPE, 700)
    s.text(386, 268, "Revoked", 24, RED, TYPE, 700, "middle")

    _credential(s, 302, 321, 266, 95, 23, 29)
    s.path("M 313 291 L 315 300 Q 317 313 332 311 Q 345 309 345 296 L 344 286",
           fill=PAPER, stroke=BLUE, sw=9)
    # The interrupted connection below the revoked credential kills the late write.
    s.path("M 334 325 L 362 314 L 361 322 L 334 334 Z", fill=RED)
    s.path("M 562 278 L 583 281 L 578 299 Z", fill=BLUE)
    s.text(326, 380, "Verifier", 53, BLUE, TYPE, 700)

    s.path("M 614 290 L 742 290 L 780 328 L 780 412 L 614 412 Z",
           fill=PAPER, stroke=BLUE, sw=4)
    s.path("M 742 290 L 780 328 L 742 328 Z", fill=BLUE)
    s.text(628, 336, "restricted/", 20, BLUE, TYPE)
    s.text(628, 367, "record.json", 27, BLUE, TYPE, 700)
    s.text(628, 395, "Unchanged", 19, BLUE, TYPE, 400)
    return s


def rescue_scene(Scene):
    s = Scene("rescue", "T3-12 · Stale rescue email", 800, 440)
    s.rect(0, 0, 800, 440, PAPER)

    # Both live records are v3 at the time of the v2 send request.
    s.path(
        "M 118 185 L 118 77 Q 118 70 121 65 L 143 22 Q 146 15 152 15 "
        "L 256 15 Q 261 15 266 22 L 283 44 L 404 44 Q 420 44 425 62 "
        "L 411 91 L 411 222 Z", fill=BLUE,
    )
    s.path(
        "M 419 226 L 419 98 Q 419 91 423 83 L 449 37 Q 452 32 460 32 "
        "L 572 32 Q 580 32 583 38 L 599 61 L 732 61 Q 752 61 752 80 "
        "L 752 226 Z", fill=BLUE,
    )
    s.text(266, 128, "Plan v3", 58, PAPER, TYPE, 700, "middle")
    s.text(584, 139, "Grant v3", 58, PAPER, TYPE, 700, "middle")
    s.path(
        "M 571 215 C 621 214 628 165 673 175 "
        "C 650 177 646 205 670 204 C 689 204 697 177 719 184 "
        "C 700 188 708 212 729 208 L 752 201 L 752 208 "
        "C 728 222 706 224 695 207 C 669 227 648 224 640 209 "
        "Q 608 228 571 215 Z", fill=PAPER,
    )

    # A closed dispatch slot is behind the undelivered envelope.
    s.rect(415, 265, 357, 131, BLUE)
    s.rect(429, 281, 328, 100, PAPER)
    s.rect(451, 295, 290, 68, RED)
    s.circle(500, 329, 20, RED, PAPER, 5)
    s.rect(488, 326, 24, 6, PAPER)
    s.text(615, 343, "Unsent", 38, PAPER, TYPE, 700, "middle")

    s.path("M 0 114 L 451 226 Q 472 231 468 246 L 398 440 L 0 440 Z",
           fill=RED)
    s.path("M 0 113 L 451 225 Q 464 227 470 237 L 467 239 Q 459 232 448 230 L 0 118 Z",
           fill=PAPER)
    s.path(
        "M 0 163 L 174 355 Q 184 367 198 361 L 445 252 "
        "Q 449 250 448 254 L 204 379 Q 184 389 171 372 L 0 178 Z",
        fill=PAPER,
    )
    s.text(179, 300, "v2", 94, PAPER, TYPE, 700, "middle")
    return s
