# The pure-CSS SHA-256 site.
#
#   make          generate index.html + sha256.css
#   make check    run the page in headless Chrome and compare with hashlib
#   make serve    serve this directory on http://localhost:8000
#   make clean    remove the generated files
PYTHON ?= python3

.PHONY: all check serve clean

all: index.html sha256.css

index.html sha256.css: gen_css.py style.css
	$(PYTHON) gen_css.py

check: all
	$(PYTHON) check.py

serve: all
	$(PYTHON) -m http.server 8000

clean:
	rm -f index.html sha256.css .check-tmp.html
