# PCI DSS

`whitehat pci -env <folder>` lists the open findings of the newest
assessment under the PCI DSS requirement each one touches.

```
6.3.3    security updates are installed in time
           F-007  high     pc1            pc1 is missing Microsoft's 2026-Nov security update (KB...)
```

## What it is

A pointer into the standard, for someone who has to answer to it and wants
to know which of whitehat's findings matter where. The numbers are from
PCI DSS v4.0.1. The few words after each number are whitehat's own.

## What it is not

- **Not an assessment.** Whether a requirement applies to a system, and
  whether it is met, is decided against the standard, in a self-assessment
  questionnaire or by an assessor. "Nothing open" means whitehat's checks
  found nothing on the hosts it has an inventory of.
- **Not the standard's text.** PCI DSS belongs to the PCI Security Standards
  Council, which gives it out under its own licence. None of it is copied
  into this project. Get the standard from
  https://www.pcisecuritystandards.org/document_library/ and read each
  requirement there.
- **Not complete.** whitehat has a check for 24 requirements, a small part
  of the standard. The command lists what it does not look at: stored card data, how
  software is written, a second factor at sign-in, entry to rooms, twelve
  months of logs, outside scans and penetration tests, policies and training.

## One thing that differs

PCI DSS asks for logs to be kept twelve months (10.5.1). whitehat drops
dated records after the charter's `log_retention_days`, 30 by default. If
you answer to PCI DSS, set that row yourself; whitehat does not change it.

## Where the numbers are

`internal/report/pci.go`: one table of requirement numbers, one table that
says which kind of finding touches which. Both are fixed in the program. No
model takes part, and nothing is sent anywhere.

## Not checked

The numbers were set from the requirement titles of v4.0.1 and have not been
reviewed by a PCI assessor. Treat a wrong pointer as a bug and report it.
