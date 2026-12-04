# Third-party notices

This repository redistributes a prebuilt `bin/webtunnel-client` binary.

## webtunnel-client

The binary is built from the Tor Project's WebTunnel pluggable transport,
version 0.0.7:

- Module: `gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel`
- Source: <https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel>
- License: MIT
- Copyright 2022 The Tor Project

### MIT License

Copyright 2022 The Tor Project

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## goptlib

The binary statically links `goptlib`, version 1.6.0:

- Module: `gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib`
- Source: <https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib>
- License: CC0 1.0 Universal (public domain dedication); no attribution is
  required.

## Rebuilding

`bin/webtunnel-client` can be rebuilt from the pinned upstream source with
`tools/build-webtunnel.sh`. See `README.md` for details.
