CXX ?= c++
CXXFLAGS ?= -std=c++17 -Wall -Wextra -pedantic -O2
LDLIBS ?= -lsqlite3

all: bounty-trail

bounty-trail: main.cpp
	$(CXX) $(CXXFLAGS) main.cpp -o $@ $(LDLIBS)

test: bounty-trail
	sh tests/smoke.sh

clean:
	rm -f bounty-trail

.PHONY: all test clean
