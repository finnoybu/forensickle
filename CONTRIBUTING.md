# Contributing to Forensickle

Thank you for wanting to help. This page says how to contribute and, in
its second half, what rights you grant when you do. Please read the
Contributor Terms before you open a pull request: a contribution cannot be
accepted without your agreement to them.

## How to contribute

### Reporting a problem

Open an issue. Say what you ran, what you expected and what happened. If a
parser reads something wrongly, say which artifact and which field.

Do not attach evidence. Never post a collected package, a source file from
a real machine, or output that names real people, accounts, hosts or
paths. Describe the shape of the data, or reproduce the problem with
values you have made up.

### Proposing a change

1. Open an issue first for anything larger than a small fix, so the
   approach can be agreed before you write it.
2. Branch from `dev` and open your pull request against `dev`.
3. Keep a pull request to one subject.

### What a change must meet

- **Tests use made-up values only.** No data from a real machine goes into
  the repository, in tests or anywhere else. Use names such as
  `ada@example.com`, addresses from the ranges reserved for documentation
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and invented
  identifiers.
- **A parser reports what the source holds.** Where a value cannot be
  read, the entry says so. A parser does not guess, and it does not fail
  on damaged input.
- **A new or changed artifact is compared.** An artifact is done when its
  results have been held against an established tool, or against the
  source read a second way, and the comparison is recorded in
  `docs/PARITY.md`.
- **Secrets stay out of results and out of packages.** If a source can
  hold a credential, a token or a key, say so in the pull request.
- **The checks pass.** From `agent/`: `cargo fmt --check`,
  `cargo clippy --all-targets` and `cargo test`. From the repository
  root: `python -m pytest parity`.
  `cargo test` and the parity tests are also run on GitHub, on Windows,
  macOS and Linux, for every pull request and every change to `dev`
  (`.github/workflows/tests.yml`); the Actions page shows the result.
  On Windows, run `cargo test` from a prompt opened as administrator:
  sixteen tests there skip themselves without the rights, and a test
  that skips itself passes. The run on GitHub has them.

### Other people's work

Do not copy code, data files, definitions or documentation from another
project into a contribution unless its license allows it and you say so in
the pull request, naming the source and its license. Do not contribute
anything derived from a product or material you have access to only under
a confidentiality obligation, a license that forbids it, or your
employment.

### Help from AI tools

You may use AI tools to help write a contribution. You are responsible for
it as if you had written every line: you must have reviewed it, you must
be able to make the grants below for it, and you must say in the pull
request that such tools were used.

## Contributor Terms

Version 1.

These terms apply to every Contribution you make to Forensickle. They are
a license from you to the Project Owner. You keep the copyright in your
Contribution and may use it in any other way you wish.

### 1. Definitions

- **Project** means Forensickle: the source code, data files, tests and
  documentation in this repository.
- **Project Owner** means the copyright holder named in the `LICENSE`
  file of the Project, and its successors and assigns.
- **You** means the person or legal entity making a Contribution. Where a
  Contribution is made on behalf of an entity, "You" means that entity and
  the person submitting it states that they are authorized to bind it.
- **Contribution** means any work of authorship, including code, data,
  tests and documentation, and any change to existing work, that You
  intentionally submit to the Project by any means, including a pull
  request, a patch, an issue or a message to the Project's maintainers.

### 2. Copyright license

You grant the Project Owner a perpetual, worldwide, non-exclusive,
royalty-free, irrevocable license to reproduce, modify, adapt, prepare
derivative works of, publicly display, publicly perform, distribute and
otherwise use Your Contribution and works derived from it, in any form and
for any purpose.

This license includes the right to sublicense these rights through any
number of tiers, and the right to license Your Contribution, alone or as
part of the Project, **under any license terms the Project Owner chooses**.
Those terms may be the Project's open source license, a different open
source license, or commercial or proprietary terms, and they may change
over time.

### 3. Patent license

You grant the Project Owner, and everyone who receives the Project or a
work derived from it from the Project Owner, a perpetual, worldwide,
non-exclusive, royalty-free, irrevocable license under any patent claims
You own or control that are necessarily infringed by Your Contribution
alone, or by its combination with the Project as it stood when You
submitted it, to make, have made, use, offer to sell, sell, import and
otherwise transfer the Contribution and the Project.

If You bring a patent claim against anyone alleging that the Project or a
Contribution in it infringes a patent, the patent license You were granted
by other contributors for the Project ends on the day the claim is filed.

### 4. Moral rights

To the extent the law allows, You waive, and agree not to assert against
the Project Owner or anyone it licenses, any moral rights in Your
Contribution, including the right to be named as its author and the right
to object to changes to it.

The Project Owner intends to credit contributors, and the history of the
repository records who made each change. Neither is a condition of these
terms.

### 5. What You confirm

By making a Contribution You confirm that:

1. **It is Yours to give.** You wrote the Contribution, or You have the
   right to submit it under these terms, and You have the legal authority
   to make the grants above.
2. **Your employer does not own it, or has agreed.** If Your employer or
   anyone else has rights to work You create, including under an
   employment, contractor or invention-assignment agreement, You have
   their permission to make this Contribution under these terms, or they
   have waived those rights for it.
3. **Other people's work is identified.** If any part of the Contribution
   is not Your original work, You have named that part, its source and its
   license in the pull request, and its license allows it to be included
   in the Project and licensed as section 2 describes.
4. **It breaks no confidence.** The Contribution contains nothing You are
   obliged to keep confidential, no trade secret of any person or company,
   and nothing derived from material You may not use this way.
5. **It contains no real evidence or personal data.** The Contribution
   contains no data collected from a real machine and no information about
   an identifiable person.
6. **You have disclosed what You know.** You have told the maintainers of
   any patent, license or other restriction You are aware of that bears on
   the Contribution.

If You learn that any of these is no longer true, You will tell the
maintainers promptly.

### 6. What these terms do not do

- They do not oblige the Project Owner to accept, use or keep any
  Contribution.
- They do not transfer ownership of Your copyright or Your patents.
- They do not give You any right to the Project's names, logos or
  trademarks.
- They do not make You responsible for supporting Your Contribution.

### 7. No warranty

Except for what You confirm in section 5, You provide Your Contribution
as it is, without warranty or condition of any kind, express or implied.

### 8. How You agree

Each pull request must contain this statement, with Your legal name, in
its description:

> I have read the Contributor Terms, version 1, in CONTRIBUTING.md and I
> agree to them for this and all my future Contributions to Forensickle.
> I am authorized to make them. Name: [your legal name]

Each commit must also be signed off with Your real name and an address
You can be reached at, as `git commit -s` does.

A Contribution made on behalf of a company or other entity needs that
statement from a person authorized to bind it, naming the entity.

If these terms change, their version number changes with them, and Your
earlier agreement continues to cover what You contributed under it.

## Questions

Open an issue, or for anything about these terms that should not be
public, contact the maintainers privately before contributing.
