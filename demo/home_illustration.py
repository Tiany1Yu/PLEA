"""Editable homepage triptych showing the operations on shared authority."""


def home_scene(Scene):
    navy = "#0D2042"
    orange = "#FF7900"
    cream = "#FFF6E0"
    font = "Arial"
    scene = Scene("home", "PCAC mechanisms and shared authorization state", 1000, 556)
    scene.rect(0, 0, 1000, 556, fill="#FFFFFF")

    # Three nested scopes show the grant retained after rebinding.
    scene.path(
        "M 148 103 C 174 102 181 116 196 129 "
        "C 219 148 235 139 259 134 C 289 126 307 140 303 170 "
        "C 301 189 291 203 306 218 C 327 236 330 246 321 274 "
        "C 312 309 280 349 242 361 C 210 371 191 365 175 351 "
        "C 157 336 140 344 121 354 C 88 370 56 363 55 335 "
        "C 55 308 55 302 33 286 C 9 267 11 238 31 217 "
        "C 49 194 73 201 78 172 C 82 139 105 105 148 103 Z",
        fill="#FFFFFF", stroke=navy, sw=6,
    )
    scene.path(
        "M 204 161 C 228 158 239 169 246 191 "
        "C 252 217 254 215 273 224 C 299 238 295 269 269 284 "
        "C 252 294 245 290 237 309 C 231 332 221 343 201 337 "
        "C 183 333 179 319 160 318 C 144 318 135 329 118 334 "
        "C 91 344 72 328 78 303 C 83 283 103 276 95 261 "
        "C 82 245 80 241 91 222 C 108 195 120 188 140 190 "
        "C 170 194 169 164 204 161 Z",
        fill=cream, stroke=navy, sw=5,
    )
    scene.path(
        "M 203 213 C 215 202 231 205 234 220 "
        "C 234 233 230 241 241 250 C 255 261 248 276 231 283 "
        "C 219 290 224 306 211 313 C 197 322 187 309 177 303 "
        "C 163 295 153 305 140 307 C 117 313 110 292 125 277 "
        "C 137 266 139 261 134 249 C 128 229 150 220 166 226 "
        "C 182 232 189 226 203 213 Z",
        fill=orange,
    )

    # Sever the single incoming edge above the reviewer and its descendants.
    for x1, y1, x2, y2 in (
        (500, 123, 464, 169), (450, 187, 418, 230),
        (500, 123, 580, 230),
        (418, 230, 379, 331), (418, 230, 452, 331),
        (580, 230, 542, 331), (580, 230, 619, 331),
    ):
        scene.line(x1, y1, x2, y2, navy, 11)
    for x, y, radius in (
        (500, 123, 24), (418, 230, 22), (580, 230, 22),
        (379, 331, 18), (452, 331, 18), (542, 331, 18), (619, 331, 18),
    ):
        scene.circle(x, y, radius, fill=navy)
    scene.rect(430, 174, 54, 8, fill=orange)

    # A reserved effect waits just short of the execution claim.
    scene.rect(686, 212, 111, 63, fill=navy)
    scene.rect(777, 220, 85, 46, fill=orange)
    scene.rect(868, 156, 15, 69, fill=navy)
    scene.rect(868, 261, 15, 68, fill=navy)
    scene.rect(892, 213, 89, 60, fill=navy)

    for x, title, caption in (
        (171, "PEAR", "Narrow the grant"),
        (500, "LBD", "Retire one branch"),
        (834, "EFEA", "Recheck at claim"),
    ):
        scene.text(x, 73, title, 47, navy, font, 900, "middle")
        scene.text(x, 409, caption, 31, navy, font, 800, "middle")

    scene.rect(7, 447, 986, 95, fill=navy)
    scene.text(500, 490, "Shared authorization state", 39, cream, font, 800, "middle")
    scene.text(500, 525, "Contract   /   Plan   /   Grants   /   Effects",
               26, cream, font, 700, "middle")
    return scene
