# Bounty Trail

I've been looking into agentic swarms for security research, especially frameworks like [ARTEX](https://github.com/BaaRai/ARTEX), mostly because I'm interested in how a group of agents can build on each other's work. ARTEX keeps a shared record of assets and a separate record of what its agents tried. That idea stuck with me: if one agent finds something interesting, the next one should know where it came from and why it matters.

This is my attempt to explore that idea on a smaller scale. I want to see whether a shared trail of observations, questions, tests, and results can make an agentic workflow more focused. Eventually, I'd like multiple agents to use the same trail without repeating work or dropping a lead just because a test is blocked.

## What I'm aiming for

- Keep one shared record of what was observed and where it came from.
- Link each proposed test to a question and the evidence behind it.
- Show which directions were checked, left open, or blocked.
- Keep program scope and testing limits with the research so they don't get lost during a handoff.
- Eventually bring in route observations from my [HAR Route Map](https://github.com/quintupleruffle/har-route-map) project.

For now, it starts a local journal and lets me add observations to it. The shared record, coverage view, and agent handoffs are still ideas I'm working toward. It doesn't send requests to a target or tell me that I've found a vulnerability. I'm using ARTEX as inspiration for the research problem; this isn't a fork or a copy of its code.

## Try the first command

I'm writing this in C++17. From the repository folder:

```sh
c++ -std=c++17 -Wall -Wextra -pedantic main.cpp -o bounty-trail
./bounty-trail init demo-program
./bounty-trail observe demo-program "The export page called a separate API route"
```

That creates `.data/demo-program.md` and adds the note under Observations.

## Local journals

The `init` command puts journals in `.data/`. Git ignores that folder, so those files don't get included in a normal commit. There's no live testing in this version.
