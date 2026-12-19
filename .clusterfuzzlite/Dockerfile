## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## ClusterFuzzLite Python Dockerfile.
## https://google.github.io/clusterfuzzlite/build-integration/python-lang/

## Image: gcr.io/oss-fuzz-base/base-builder-python -- the canonical Python base
## for OSS-Fuzz / ClusterFuzzLite, published by Google's OSS-Fuzz project. The
## language guide tells integrators to use this exact path:
##   https://github.com/google/oss-fuzz/tree/master/infra/base-images/base-builder-python
##   https://google.github.io/oss-fuzz/getting-started/new-project-guide/python-lang/
##
## The digest MUST match across our Python CFLite packages (privleap, sdwdate,
## helper-scripts) -- a developer-meta-files-tests check FAILS if they diverge.
## :latest stays matched to clusterfuzzlite-run-fuzzers:v1's ABI (Ubuntu 20.04 /
## glibc 2.31), so binaries built here land cleanly in the run container. Do not
## pin to an ubuntu-24-04 tag without also forking CFLite's run image (see
## google/clusterfuzzlite#145 / #146). Refresh all three in one digest swap when
## OSS-Fuzz republishes :latest at a new ABI.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:9dd557a4ba0e0cdfbeabc0bb115c98896f2dab68c3e8f301abf169469b8b5ef5

## The fuzz harnesses + corpus live in org-ai-assisted/dist-ai (the single
## source for privleap's test/fuzz logic), NOT this package. Clone them at build
## time: the CFLite build context is this repo's git tree, so a workspace
## checkout never reaches the COPY below. dist-ai is public; @ai is the org's
## live integration line (master lags), matching every reusable-workflow caller.
## build.sh compiles the SAME atheris harnesses the in-process
## privleap-tests-fuzz-atheris lane runs.
## A WARM local builder caches this clone by the RUN text, not the remote head,
## so an advanced dist-ai@ai is picked up only on a cache-busting rebuild
## (--no-cache, or a builder prune). CFLite CI builds COLD -- fresh runner, no
## persisted layer cache -- so it always clones the current @ai; the staleness
## is local-iteration only. Deliberately NOT force-busted via an ADD of the
## branch ref: that busts only under BuildKit, and on every cold build (all of
## CI) it adds a mandatory unauthenticated api.github.com fetch that can
## rate-limit the fuzz build -- a new failure mode for a non-CI problem.
RUN git clone --depth 1 --branch ai \
      https://github.com/org-ai-assisted/dist-ai "$SRC/dist-ai"

## Drop in the pinned portable CPython 3.13.5 + build toolchain (pyinstaller,
## atheris) from dist-ai's single source (usr/share/clusterfuzzlite-lib), so
## pyinstaller runs under 3.13.5 and the onefile bundles it. The base's Python
## 3.11 cannot PARSE privleap's PEP 701 f-strings (3.12+) -- analysis would
## silently drop privleap.privleap and every harness fail at startup. build.sh
## puts /opt/python/bin first on PATH.
RUN bash "$SRC/dist-ai/usr/share/clusterfuzzlite-lib/install-portable-cpython.sh"

COPY . $SRC/privleap
COPY .clusterfuzzlite/build.sh $SRC/build.sh
WORKDIR $SRC/privleap
