"""Startup banner: a little robot takes a payload and dies, then the logo."""

import os
import shutil
import sys
import time

LOGO = r"""
 ___         ___         ______  __      _______       ________   _________  ___          ____       ___   __
/\  \       /\  \       /\   __\/  \_   /\   __ \__   /\  ____/  /\   __   \/\  \        /   _\__   /\  \_/> \
\ \ ,\      \ \ ,\      \ \  \/\ <\ ,\  \ \, \/>_ <_  \ \,\__/_  \ \ ,\/>__/\ \ ,\      /\  \/> ,\  \ \_____ ,\
 \ \ \\____  \ \ \\____  \ \  \ \/ \ \\  \ \\  //\  \  \ \\ __/_  \ \ \\/_/  \ \ \\____ \ \   __ \\  \/____<\ \\
  \ \______\  \ \______\  \ \__\/ \ \__\  \ \__\\ \__>  \ \_____\  \ \__\     \ \______\ \ \__\/\__\   /\_______\
   \/______/   \/______/   \/__/   \/__/   \/__/ \/_/    \/_____/   \/__/      \/______/  \/__/\/__/   \/_______/
""".strip("\n").splitlines()

SMALL_LOGO = ["llmreplay"]

# Every frame is 8 lines tall so it can be redrawn in place.
# (art, color, seconds to hold)
FRAMES = [
    ([
        "                          ",
        "           o              ",
        "           |              ",
        "        .-----.           ",
        "        | o o |           ",
        "        |  -  |           ",
        "        '-----'           ",
        "         d   b            ",
    ], "cyan", 0.45),
    ([
        "                          ",
        "           o              ",
        "           |              ",
        "        .-----.           ",
        "        | - - |           ",
        "        |  -  |           ",
        "        '-----'           ",
        "         d   b            ",
    ], "cyan", 0.12),
    ([
        "                          ",
        "           o              ",
        "           |              ",
        "        .-----.   <<<<    ",
        "        | o o |  payload  ",
        "        |  o  |           ",
        "        '-----'           ",
        "         d   b            ",
    ], "cyan", 0.35),
    ([
        "                          ",
        "           o              ",
        "           |              ",
        "        .-----. <<<<      ",
        "        | O O |payload    ",
        "        |  O  |           ",
        "        '-----'           ",
        "         d   b            ",
    ], "cyan", 0.25),
    ([
        "         \\  *  /          ",
        "      *  -- o --  *       ",
        "         /  |  \\          ",
        "     *  .-----.  *        ",
        "      ~ |#@!%$| ~         ",
        "     *  |  ~  |  *        ",
        "        '-----'           ",
        "       ~ d   b ~          ",
    ], "yellow", 0.18),
    ([
        "        *   *   *         ",
        "      \\  -- o --  /       ",
        "   *     /  |  \\     *    ",
        "        .-----.           ",
        "     ~~ |%$#@!| ~~        ",
        "        |  #  |           ",
        "   *    '-----'    *      ",
        "         d   b            ",
    ], "yellow", 0.18),
    ([
        "                          ",
        "                          ",
        "           ,_             ",
        "        .-----.           ",
        "        | x x |           ",
        "        |  _  |           ",
        "        '-----'           ",
        "         d   b            ",
    ], "red", 0.35),
    ([
        "            ~             ",
        "          ~               ",
        "           ,_  ~          ",
        "        .-----.           ",
        "        | x x |           ",
        "        |  -  |           ",
        "        '-----'           ",
        "       ___d_b___          ",
    ], "gray", 0.0),
]

COLORS = {"cyan": "36", "yellow": "93", "red": "91", "gray": "90", "white": "97"}


def _paint(text, color, use_color):
    return f"\x1b[{COLORS[color]}m{text}\x1b[0m" if use_color else text


def show(version="", animate=True):
    out = sys.stdout
    if not out.isatty():
        return  # piped or redirected: keep the output clean
    if os.name == "nt":
        os.system("")  # turns on ANSI escape codes in older Windows consoles
    use_color = not os.environ.get("NO_COLOR")

    width = shutil.get_terminal_size((120, 30)).columns
    logo = LOGO if width > max(len(l) for l in LOGO) else SMALL_LOGO
    logo_width = max(len(l) for l in logo)
    pad = " " * max(0, (logo_width - len(FRAMES[0][0][0])) // 2)
    height = len(FRAMES[0][0])

    try:
        if animate:
            out.write("\x1b[?25l")  # hide the cursor while drawing
        frames = FRAMES if animate else FRAMES[-1:]
        for i, (art, color, hold) in enumerate(frames):
            if i:
                out.write(f"\x1b[{height}A")  # jump back up and redraw over the last frame
            for line in art:
                out.write("\r\x1b[2K" + pad + _paint(line, color, use_color) + "\n")
            out.flush()
            time.sleep(hold)
        out.write("\n")
        for line in logo:
            out.write(_paint(line, "red", use_color) + "\n")
            out.flush()
            if animate:
                time.sleep(0.04)
        tagline = f"v{version}"
        out.write("\n" + " " * max(0, (logo_width - len(tagline)) // 2)
                  + _paint(tagline, "gray", use_color) + "\n\n")
    except KeyboardInterrupt:
        pass
    finally:
        if animate:
            out.write("\x1b[?25h")  # cursor back
        out.flush()
