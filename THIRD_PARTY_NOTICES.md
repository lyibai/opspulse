# Third-party software

## three.js 0.187.0 (MIT)

`static/three-bundle.js` is a local, minified bundle of three.js and these add-ons from its `examples/jsm` folder:
OrbitControls, EffectComposer, RenderPass, UnrealBloomPass, OutputPass, CSS2DRenderer and RoundedBoxGeometry.
It is used only by the digital twin's 3D view. It is served from this installation; nothing is loaded from a CDN.

It was built with: `esbuild entry.js --bundle --minify --format=iife --global-name=THREEX`.

The MIT License

Copyright © 2010-2026 three.js authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.

## xterm.js (MIT)

`static/xterm.js` and `static/xterm.css` are the xterm.js terminal emulator, used by the web terminal. They are served from
this installation; nothing is loaded from a CDN. The licence text is also shipped as `static/LICENSE-xterm.txt`.

```
Copyright (c) 2017-2019, The xterm.js authors (https://github.com/xtermjs/xterm.js)
Copyright (c) 2014-2016, SourceLair Private Company (https://www.sourcelair.com)
Copyright (c) 2012-2013, Christopher Jeffrey (https://github.com/chjj/)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

## xterm-addon-fit (MIT)

`static/xterm-addon-fit.js` sizes the web terminal to its window. The licence text is also shipped as
`static/LICENSE-xterm-addon-fit.txt`.

```
Copyright (c) 2019, The xterm.js authors (https://github.com/xtermjs/xterm.js)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

## Rajdhani font (SIL Open Font License 1.1)

`static/twinx/fonts/rajdhani-latin-*-normal.woff2` (weights 400, 500, 600 and 700, Latin subset) are the Rajdhani font by
the Indian Type Foundry, used for headings and figures in the digital twin displays. Copyright (c) 2014 Indian Type Foundry.
The font is licensed under the SIL Open Font License, Version 1.1; the full licence text is shipped as
`static/twinx/fonts/OFL-Rajdhani.txt`. The font files are unmodified and are not sold on their own.

## Standalone Python for macOS agents (PSF License, optional, not bundled)

`tools/fetch_agent_python.py` downloads CPython builds for macOS (Apple silicon and Intel) from the
python-build-standalone project (https://github.com/astral-sh/python-build-standalone) and verifies them
against the release's SHA256SUMS. They are not part of this repository or its packages. When an administrator
prepares them, the platform serves them at `/agent/python/`, and the agent installer uses them only on a Mac
that has no Python 3.6 or later.

CPython is distributed under the Python Software Foundation License Version 2
(https://docs.python.org/3/license.html). The builds include third-party libraries under their own licences
(such as OpenSSL, SQLite, libffi, zlib, XZ Utils and bzip2), listed with their licences in the
python-build-standalone documentation. The CPython licence is included in each build as
`python/lib/python3.*/LICENSE.txt`.

## Open-source security scanners (optional, not bundled)

The security checks can run these programs when an administrator has installed them. They are separate programs,
are not shipped with OpsPulse, and are only executed as external commands; their licences apply to them, not to OpsPulse.

| Program | Licence | Used for | Where it runs |
|---|---|---|---|
| Trivy (Aqua Security) | Apache-2.0 | CVE matching of the package list (SBOM) | scan node: `<dir>/trivy`, database `<dir>/trivy-cache` |
| Grype (Anchore) | Apache-2.0 | CVE matching of the same SBOM, alone or merged with Trivy | scan node: `<dir>/grype`, database `<dir>/grype-db` |
| Lynis (CISOfy) | GPL-3.0 | read-only host audit | copied from the tools folder to the checked server for the run |
| OpenSCAP (`oscap`) + SCAP Security Guide | LGPL-2.1+ / BSD-3-Clause | read-only `xccdf eval` compliance assessment | installed by the administrator on the checked server |
| Nmap | Nmap Public Source License | top-1000-port scan of public addresses | monitoring server (`PATH` or the tools folder) |

The vulnerability data used by Trivy and Grype comes from their upstream feeds under those projects' terms; the CISA
Known Exploited Vulnerabilities catalogue is a U.S. government work.

## Optional Python libraries (not bundled)

OpsPulse itself uses only the Python standard library. The features below use a library only if an administrator has
installed it with `pip`; these libraries are not shipped with OpsPulse and their licences apply to them.

| Library | Licence | Used for |
|---|---|---|
| ReportLab | BSD-3-Clause | generating report PDFs on the server (without it, CSV export and the print page remain available) |
| PyMySQL | MIT | connection test and migration tool for an external MySQL / MariaDB database |
| mysqlclient (`MySQLdb`) | GPL-2.0-or-later | the same, as an alternative MySQL driver |
| pg8000 | BSD-3-Clause | connection test and migration tool for an external PostgreSQL database |
| psycopg2 | LGPL-3.0-or-later (with exceptions) | the same, as an alternative PostgreSQL driver |

Fonts used inside generated PDFs are read from the server's own system fonts (or `MONITOR_PDF_FONT`), or ReportLab's
built-in CID fonts; OpsPulse does not ship them.
