# Contributing to CyberNexus

Thanks for helping improve CyberNexus! A few guidelines keep the project easy to
build and review.

## Development setup

- Install the .NET 10 SDK.
- Build everything from the repository root:

  ```bash
  dotnet build CyberNexus.slnx
  ```

- Run the server during development:

  ```bash
  dotnet run --project src/CyberNexus.Server
  ```

## Pull requests

- Keep each pull request focused on one change.
- Describe what changed and how you tested it.
- Make sure `dotnet build CyberNexus.slnx` passes before opening the PR.
- Do not commit secrets, tokens, or local database files.

## Commit messages

Use short, imperative subject lines (for example, `Add website blocking
validation`). When several people work on a commit, credit them with a
`Co-authored-by:` trailer.
