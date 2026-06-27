# -*- coding: utf-8 -*-
"""patch_assets_js.py — rewrite the main JS bundle of the extracted Tauri
launcher so that:

  A) the login screen never renders — the app goes straight to the home page
  B) the top-right AccountMenu slot in Navigation is replaced with an inline
     "register" button that opens <register_url> in the system browser
  C) the zh-CN translation of `launch.server_unreachable` is replaced by
     "无法更新服务器,正常游戏" (with the <error> BBCode wrapper stripped, so
     it renders as a normal white prompt rather than a red error)
  D) the zh-CN translation of `launch.local` is blanked out, so the secondary
     "您可以启动本地版本 ..." subtext disappears
  E) LaunchPanel's state dispatch (`currentState = props[status.state]`) is
     hard-redirected to `props.upToDate`, so even when the launcher is stuck
     in `serverUnreachable` (the design steady state for this fork) the UI
     renders the green "一切都是最新的!" message + primary "开始游戏" button
  F) the upToDate-branch subtext ("版本: ... - 地区: ...") gets fallback
     values for `version` and `region` so the line still renders even when
     buildVersion or account is undefined (which is the steady state in
     this fork: Patch A skips login → no account → no region; the offline
     path may also fail to populate buildVersion via ipc.client_version)
  G) Patcher.patchConfig is extended to write `SET locale "<wowLocale>"`
     into Config.wtf based on the launcher's current language setting, so
     WoW launches in whatever language was selected in the launcher's
     TopBar LanguageDialog
  J) the Preferences.closeOnLaunch branch in `patcher.ts:launchWoW` is forced
     to the `else` path. Original ternary `Te.get().closeOnLaunch ? zi.close()
     : (zi.hide(), cn.gameLaunched())` is replaced by just `(zi.hide(),
     cn.gameLaunched())`. Reason: this fork embeds twtunnel.dll in the Tauri
     launcher process. If the user has closeOnLaunch=true in Settings,
     Window.close() exits the launcher process → twtunnel.dll dies →
     WoW.exe spawns standalone with no TLS tunnel for the world server →
     game stuck at "已经连接". Setting toggle in UI keeps working (just
     stored in preferences), but the value is ignored at launch time.

Patches C and D are zh-CN only — other languages still see the original error
text. Add equivalent anchors per language if needed.

The script edits one file in place: whichever `index-*.js` is referenced by
`<assets_dir>/index.html`. Precise string anchors are used (see
ANCHOR_*_OLD below). If any anchor is missing, the script exits non-zero and
changes nothing — that means the upstream launcher was re-bundled and the
minified variable names (K3, $H, SS, du, He, UM, ...) or translation strings
have been reshuffled. Re-run probe_exe_strings.py against the new bundle, find
the new equivalents, and update the anchor constants in this file.

Usage:
    python patch_assets_js.py --assets-dir <dir> --register-url <url>

Example (driven from build.ps1):
    python scripts/patch_assets_js.py ^
        --assets-dir build/extracted-assets ^
        --register-url https://game.mmorpg-network.com/register
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path


# ─── Anchor A: App.tsx three-way return ───────────────────────────────────────
# Original three-way decision inside App's `useQuery({ query: async () => ... })`:
#
#   regionsOk ? (accountExists ? HOME : SIGNIN_with_lang) : SIGNIN_empty
#
# We replace the whole ternary with the HOME branch unconditionally. The HOME
# branch keeps its side-effect comma chain (`await ea.applyAll(), ..., jsx(...)`)
# so realmlist patching, updater verify, and addon verify still run.

ANCHOR_A_OLD = (
    'i.ok?((f=Te.get().account)==null?void 0:f.split("@")[1])?'
    '(await ea.applyAll(),i1(t),cn.verify(!1,t),qn.verify(!1,t),'
    'E.jsxs(E.Fragment,{children:[E.jsx(K3,{}),E.jsx(TS,{}),E.jsx(q3,{})]}))'
    ':E.jsx(SS,{region:xq(Te.get().language,i.data)})'
    ':E.jsx(SS,{region:""})'
)

ANCHOR_A_NEW = (
    '(await ea.applyAll(),i1(t),cn.verify(!1,t),qn.verify(!1,t),'
    'E.jsxs(E.Fragment,{children:[E.jsx(K3,{}),E.jsx(TS,{}),E.jsx(q3,{})]}))'
)

# ─── Anchor B: Navigation's AccountMenu render slot ───────────────────────────
# The original (React Compiler-emitted) cache slot reads:
#
#   let _;
#   e[12]===Symbol.for("react.memo_cache_sentinel") ? (_=E.jsx($H,{}),e[12]=_) : _=e[12];
#
# We swap $H (AccountMenu) for an inline TextButton (`He`) carrying the
# UserPlus icon (`UM`) whose onClick opens the register URL via plugin-shell's
# `open` (`du`). Button label uses the existing translation key
# `sign_in.sign_up` which renders as "注册" / "Sign Up" in the i18n bundle. `t`
# is captured from the outer Navigation scope (the `const t = Nt()` above
# this line is preserved).

ANCHOR_B_OLD = (
    'let _;e[12]===Symbol.for("react.memo_cache_sentinel")?'
    '(_=E.jsx($H,{}),e[12]=_):_=e[12];'
)

ANCHOR_B_NEW_TEMPLATE = (
    'let _;e[12]===Symbol.for("react.memo_cache_sentinel")?'
    '(_=E.jsx(He,{{icon:UM,onClick:()=>du({register_url_lit}),'
    'className:"text-white/90",children:t({{id:"sign_in.sign_up"}})}}),'
    'e[12]=_):_=e[12];'
)

# ─── Anchor C: zh-CN launch.server_unreachable translation ────────────────────
# In the i18n dictionary chunk for Chinese the entry reads (verbatim):
#   "launch.server_unreachable":"<error>错误：</error>无法访问更新服务器"
# We drop the <error>...</error> BBCode wrapper so IntlProvider renders it as
# plain white text instead of red error text, and rephrase to a friendly
# "still playable" message.

ANCHOR_C_OLD = (
    '"launch.server_unreachable":"<error>错误：</error>无法访问更新服务器"'
)
ANCHOR_C_NEW = '"launch.server_unreachable":"无法更新服务器,正常游戏"'

# ─── Anchor D: zh-CN launch.local translation ─────────────────────────────────
# Original zh-CN value: "您可以启动本地版本 {version}". LaunchPanel renders
# this as small grey subtext under the main prompt. We replace it with a
# single space so the subtext line renders blank (an empty string makes
# react-intl fall back to printing the message ID "launch.local" itself).

ANCHOR_D_OLD = '"launch.local":"您可以启动本地版本 {version}"'
ANCHOR_D_NEW = '"launch.local":" "'

# ─── Anchor E: LaunchPanel state dispatch → forced upToDate ───────────────────
# Inside LaunchPanel's React Compiler emit, `lt` is the props object carrying
# all 8 state branches (verifying / serverUnreachable / launcherOutdated /
# updateAvailable / updating / upToDate / failed / gameRunning), `r.state` is
# `status.state`, and `Mt` is `currentState`. Hard-redirect the dispatch so
# the upToDate branch always renders, regardless of Updater's actual state.
# Anchor includes the unique `lt=e[141]` cache-slot assignment right before
# the dispatch, so it matches exactly one position in the bundle.

ANCHOR_E_OLD = '):lt=e[141];const Mt=lt[r.state];'
ANCHOR_E_NEW = '):lt=e[141];const Mt=lt.upToDate;'

# ─── Anchor F: LaunchPanel upToDate subtext version/region fallback ───────────
# Inside LaunchPanel's upToDate branch, the subtext renders:
#   <FormattedBeMessage message={{ id:"launch.version",
#                                  values:{ version:s, region:i } }} />
# where s = Context.useWatch("buildVersion") and i = account?.split("@")[1].
# In this fork, Patch A skips login → account is undefined → region (i) is
# undefined; and in the offline path Updater.verify() bails before populating
# buildVersion. When either value is undefined, react-intl's ICU template
# misbehaves and the entire subtext line disappears. We inject `||` fallbacks
# so the line always renders something meaningful.

ANCHOR_F_OLD = 'values:{version:s,region:i}'
ANCHOR_F_NEW = 'values:{version:s||"1.18.1",region:i||"SEA"}'

# ─── Anchor G: Patcher.patchConfig — write SET locale to Config.wtf ───────────
# In the original Patcher.patchConfig the Config.wtf override block doesn't
# touch `locale`, so WoW always uses whatever locale was already in the
# user's Config.wtf (or enUS if absent). We append a `locale` field whose
# value is mapped from `Te.get().language` (launcher language: cn/en/pt/es/
# de/ru → WoW locale: zhCN/enUS/ptPT/esES/deDE/ruRU). This makes WoW respect
# the LanguageDialog selection in the launcher's TopBar.
#
# Note: this only sets Config.wtf's locale string. WoW also needs the
# matching `Data/<locale>/` directory to exist on disk — that's a client-
# install concern, not a patcher concern.

# Anchor includes the closing `}` of the override object literal so that
# ANCHOR_G_NEW is NOT a superstring of ANCHOR_G_OLD — otherwise the
# idempotency check in replace_exactly_once would re-apply on every run
# (OLD would still appear as a prefix of NEW after the first patch).
ANCHOR_G_OLD = (
    'scriptMemory:0,hwDetect:0,M2UseShaders:1,M2Faster:0,checkAddonVersion:0}'
)
ANCHOR_G_NEW = (
    'scriptMemory:0,hwDetect:0,M2UseShaders:1,M2Faster:0,checkAddonVersion:0,'
    'locale:({cn:"zhCN",en:"enUS",pt:"ptPT",es:"esES",de:"deDE",ru:"ruRU"})'
    '[Te.get().language]||"enUS"}'
)

# ─── Anchor J: 焊死 closeOnLaunch=false (永远 hide, 永不 close) ────────────────
# `patcher.ts:launchWoW` 原本是 closeOnLaunch ? Window.close() : (Window.hide(),
# Updater.gameLaunched()). 玩家 Settings 里勾了 closeOnLaunch → 启动器 close →
# 嵌入的 twtunnel.dll 死 → WoW.exe 单独跑无 TLS tunnel → 卡"已经连接"。
# 这里强制走 else 分支 (hide + gameLaunched), 玩家选项失效但 setting toggle 还
# 在 UI 里 (能勾, 只是值在 launch 时被忽略)。
# 变量名 Te/zi/cn 是 minified, 升级 bundle 后可能换 — anchor 失配就重跑
# probe_exe_strings.py 找新名字。
ANCHOR_J_OLD = 'Te.get().closeOnLaunch?zi.close():(zi.hide(),cn.gameLaunched())'
ANCHOR_J_NEW = '(zi.hide(),cn.gameLaunched())'


def find_main_bundle(assets_dir: Path) -> Path:
    """Read index.html, extract the script tag's src attribute, return the
    absolute path of the JS file under assets_dir/assets/."""
    index_html = assets_dir / "index.html"
    if not index_html.exists():
        sys.exit(f"[FAIL] {index_html} not found")
    html = index_html.read_text(encoding="utf-8")
    m = re.search(r'<script[^>]+src="/assets/(index-[A-Za-z0-9_-]+\.js)"', html)
    if not m:
        sys.exit(f"[FAIL] could not find <script src=/assets/index-*.js> in {index_html}")
    bundle = assets_dir / "assets" / m.group(1)
    if not bundle.exists():
        sys.exit(f"[FAIL] bundle referenced by index.html does not exist: {bundle}")
    return bundle


def replace_exactly_once(
    text: str, old: str, new: str, anchor_label: str
) -> tuple[str, bool]:
    """Replace old with new in text. Require exactly one occurrence; otherwise
    fail loud — both 0 (anchor went stale) and >1 (ambiguous) are bugs.

    Idempotency: if old isn't there but new already is, assume this bundle was
    already patched on a previous run and return (text, False) signalling
    "nothing to do" rather than erroring.

    Returns (new_text, did_replace).
    """
    n_old = text.count(old)
    if n_old == 0:
        if new and text.count(new) >= 1:
            return text, False  # already patched
        sys.exit(
            f"[FAIL] anchor {anchor_label!r} not found. The upstream launcher\n"
            "       was probably re-bundled; minified variable names have changed.\n"
            "       Re-run scripts/probe_exe_strings.py and update the anchor\n"
            "       constants at the top of patch_assets_js.py."
        )
    if n_old > 1:
        sys.exit(
            f"[FAIL] anchor {anchor_label!r} matched {n_old} times — refusing to\n"
            "       patch ambiguously. Add more surrounding context to the anchor."
        )
    return text.replace(old, new, 1), True


def patch_bundle(bundle: Path, register_url: str, verbose: bool = True) -> None:
    # Use bytes I/O + explicit UTF-8 decode so Python doesn't silently turn
    # \r\n into \n on read (or back into \r\n on write). The downstream
    # repack_assets.py compares raw bytes to detect modified assets — even
    # though JS semantics treat \r\n == \n, we want byte-for-byte stability.
    raw = bundle.read_bytes()
    text = raw.decode("utf-8")
    orig_len = len(raw)

    # Patch A
    text, did_a = replace_exactly_once(text, ANCHOR_A_OLD, ANCHOR_A_NEW, "A (skip login)")
    if verbose:
        print("[ok] Patch A applied (skip login)" if did_a
              else "[skip] Patch A already applied")

    # Patch B — register URL is embedded as a JSON string literal so any
    # unusual chars (quotes, backslashes) are escaped safely.
    register_url_lit = json.dumps(register_url)
    anchor_b_new = ANCHOR_B_NEW_TEMPLATE.format(register_url_lit=register_url_lit)
    text, did_b = replace_exactly_once(
        text, ANCHOR_B_OLD, anchor_b_new, "B (AccountMenu → register)"
    )
    if verbose:
        print(f"[ok] Patch B applied (register URL = {register_url})" if did_b
              else "[skip] Patch B already applied")

    # Patch C — zh-CN server_unreachable text → "请开始游戏"
    text, did_c = replace_exactly_once(
        text, ANCHOR_C_OLD, ANCHOR_C_NEW, "C (zh-CN server_unreachable)"
    )
    if verbose:
        print("[ok] Patch C applied (zh-CN server_unreachable → 无法更新服务器,正常游戏)" if did_c
              else "[skip] Patch C already applied")

    # Patch D — zh-CN launch.local → " "
    text, did_d = replace_exactly_once(
        text, ANCHOR_D_OLD, ANCHOR_D_NEW, "D (zh-CN launch.local blank)"
    )
    if verbose:
        print("[ok] Patch D applied (zh-CN launch.local blanked)" if did_d
              else "[skip] Patch D already applied")

    # Patch E — force LaunchPanel dispatch to upToDate
    text, did_e = replace_exactly_once(
        text, ANCHOR_E_OLD, ANCHOR_E_NEW, "E (force upToDate dispatch)"
    )
    if verbose:
        print("[ok] Patch E applied (force upToDate dispatch)" if did_e
              else "[skip] Patch E already applied")

    # Patch F — upToDate subtext: fallback version/region so the line always renders
    text, did_f = replace_exactly_once(
        text, ANCHOR_F_OLD, ANCHOR_F_NEW, "F (subtext version/region fallback)"
    )
    if verbose:
        print('[ok] Patch F applied (subtext fallback: version="1.18.1", region="SEA")' if did_f
              else "[skip] Patch F already applied")

    # Patch G — write SET locale "<wowLocale>" into Config.wtf
    text, did_g = replace_exactly_once(
        text, ANCHOR_G_OLD, ANCHOR_G_NEW, "G (Config.wtf locale follows launcher language)"
    )
    if verbose:
        print("[ok] Patch G applied (Config.wtf locale follows launcher language)" if did_g
              else "[skip] Patch G already applied")

    # Patch J — force closeOnLaunch ignored (launcher always hides, never closes)
    text, did_j = replace_exactly_once(
        text, ANCHOR_J_OLD, ANCHOR_J_NEW, "J (force closeOnLaunch=false, keep twtunnel alive)"
    )
    if verbose:
        print("[ok] Patch J applied (closeOnLaunch ignored; launcher always hides)" if did_j
              else "[skip] Patch J already applied")

    new_raw = text.encode("utf-8")
    bundle.write_bytes(new_raw)
    if verbose:
        delta = len(new_raw) - orig_len
        print(
            f"[ok] wrote {bundle.name}: {orig_len} → {len(new_raw)} bytes "
            f"({delta:+d})"
        )


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--assets-dir",
        type=Path,
        required=True,
        help="directory containing index.html + assets/ (typically build/extracted-assets)",
    )
    ap.add_argument(
        "--register-url",
        required=True,
        help="absolute URL to open when the user clicks the register button",
    )
    ap.add_argument(
        "--quiet", action="store_true", help="suppress per-step log lines"
    )
    args = ap.parse_args()

    bundle = find_main_bundle(args.assets_dir)
    if not args.quiet:
        print(f"[+] main bundle = {bundle}")
    patch_bundle(bundle, args.register_url, verbose=not args.quiet)


if __name__ == "__main__":
    main()
