# Contributing to IAI ITC DLP

Every kind of contribution is welcome. The [Table of Contents](#table-of-contents) lists the ways you can help and how this project handles each one.

## Table of Contents

- [I Have a Question](#i-have-a-question)
- [I Want To Contribute](#i-want-to-contribute)
  - [Reporting Bugs](#reporting-bugs)
  - [Suggesting Enhancements](#suggesting-enhancements)
  - [Your First Code Contribution](#your-first-code-contribution)
- [Styleguides](#styleguides)
  - [Commit Messages](#commit-messages)

## I Have a Question

> We assume you've read the [Documentation](index.md) before asking.

Search the existing [Issues](https://github.com/fabriziosalmi/aidlp/issues) first, since one may already help. If you find a matching issue and still need clarification, ask your question there. A quick internet search first is worth it too.

## I Want To Contribute

### Reporting Bugs

- **Make sure the bug hasn't been reported already** by searching [Issues](https://github.com/fabriziosalmi/aidlp/issues) on GitHub.
- If no open issue covers the problem, [open a new one](https://github.com/fabriziosalmi/aidlp/issues/new). Give it a **title and clear description**, as much relevant information as you can, and a **code sample** or an **executable test case** showing the expected behavior that isn't happening.

### Suggesting Enhancements

- Open a new issue with the label `enhancement`.
- Explain why most users would find it useful.

### Your First Code Contribution

1.  **Fork the repository** on GitHub.
2.  **Clone your fork** locally.
3.  **Set up the environment**:
    ```bash
    python3.12 -m venv .venv
    source .venv/bin/activate
    pip install poetry
    poetry install
    python -m spacy download en_core_web_sm
    ```
4.  **Create a branch** for your changes.
5.  **Make your changes**.
6.  **Run tests** to check nothing broke:
    ```bash
    poetry run pytest tests/
    ```
7.  **Commit your changes** (see [Commit Messages](#commit-messages)).
8.  **Push to your fork** and open a **Pull Request**.

## Styleguides

### Code Style

- We lint with **flake8**.
- Run `poetry run flake8 .` before you commit.

### Commit Messages

- Use the present tense ("Add feature" not "Added feature").
- Use the imperative mood ("Move cursor to..." not "Moves cursor to...").
- Keep the first line to 72 characters or less.
- Reference issues and pull requests freely after the first line.
