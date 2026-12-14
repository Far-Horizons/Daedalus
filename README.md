# Daedalus documentation
## The goal of Daedalus
The end product this project is aimed at is a collection of tools and automations that take care of all my bug-bounty related needs. The project started with learning as its single largest priority, and understanding is still the point: this entire project is building tools that I could have just downloaded and easily wired together. I choose not to do this as I want to deepen my understanding of everything related to cybersec (currently with a BBH focus). I want to have a deeper understanding of how tools work under the hood, how various bug classes work, how they can be detected, how websites and scanning these website work, basically everything. This project is born out of this desire to learn, and a passion for understanding the deeper mechanisms of things.

## AI coding agent usage
Until now I wrote all the code myself and used AI only to explain concepts, give feedback, and steer me when I was stuck. That taught me a lot, but it was slow, and I want Daedalus to reach a working state. From here on, most code is AI-generated.

My role moves to planning, discussing ideas, structure, and decision making, and I am involved in every one of those steps. The learning focus shifts with it: less about writing the raw code, more about a deep understanding of how every part of Daedalus works and how the parts interact. To keep that understanding, every piece of work follows the same loop: we discuss it, the AI writes a plan (including the concepts behind it), I approve it, the AI builds it up to a checkpoint, and then it explains what it built, updates the documentation, and quizzes me on how it works. The working rules for the AI are in `CLAUDE.md`.

## Modularity
The goal is to have Daedalus built so that every module is functional on it's own, while at the same time having smooth interaction with the other modules. For example, both Proteus (subdomain permutation engine) and Argus (subdomain monitoring) will run completely independently, but are also able to smoothly feed each-other data regarding subdomains.

## Documentation
Every module will contain its own README, which shortly explains what the module is about. There is also a `Daedalus_Docs/` directory. This is an obsidian (.md) based documentation for the project. I have opted to use obsidian here as I have found it to be a great tool for learning, tracking interactions, etc. This documentation is currently not included in the repo, as it is still in a messy personal state.