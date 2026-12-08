# C++20, standard library only. See README.md.
#
#   make                 builds ./btgs-check and ./btgs-analyse
#   make test            unit tests, built with the address and undefined-behaviour sanitizers
#   make verify          runs btgs-check (with sanitizers) on ../data at height 17416 and compares with
#                        verwacht-17416.txt (values the node returned) and ../results/17416/btgs-balances.csv
#   make verify-analyse  runs btgs-analyse and checks its output against the numbers of the community scripts
#   make verify-pack TIP=<height> PACK=<dir>
#                        compares btgs-analyse with the output of the two new scripts of the pack at the same tip
CXX ?= g++
WARN = -Wall -Wextra -Wpedantic
OPT = -std=c++20 -O2 $(WARN)
SAN = -std=c++20 -O1 -g $(WARN) -fsanitize=address,undefined -fno-sanitize-recover=all
HDRS = $(wildcard src/*.hpp)

all: btgs-check btgs-analyse

btgs-check: src/main.cpp $(HDRS)
	$(CXX) $(OPT) -o $@ src/main.cpp

btgs-analyse: src/analyse.cpp $(HDRS)
	$(CXX) $(OPT) -o $@ src/analyse.cpp

btgs-check-san: src/main.cpp $(HDRS)
	$(CXX) $(SAN) -o $@ src/main.cpp

test_units: tests/test_units.cpp $(HDRS)
	$(CXX) $(SAN) -o $@ tests/test_units.cpp

test: test_units
	./test_units

verify-pack: btgs-analyse
	bash verify-pack.sh $(TIP) $(PACK)

verify: btgs-check-san
	sh verify.sh

verify-analyse: btgs-analyse
	sh verify-analyse.sh

clean:
	rm -f btgs-check btgs-check-san btgs-analyse test_units verify.out verify-balances.csv verify-own.sorted verify-ref.sorted verify-analyse-*.out verify-pack-*.out

.PHONY: all test verify verify-analyse verify-pack clean
