"""Single entry for guarded legacy shell commands."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import safety


def main():
    if len(sys.argv) < 2:
        raise safety.Refusal("COMMAND_REQUIRED", 2)
    command, argv = sys.argv[1], sys.argv[2:]
    if command in {"audit", "claude", "system", "deps"} and argv == ["--version"]:
        safety.emit({"name": "mac-env-hardening", "version": "2.6.0", "command": command})
        return 0
    if command == "audit":
        import deployment

        return deployment.main(argv)
    if command == "claude":
        import claude_data

        return claude_data.main(argv)
    if command == "system":
        import system_ops

        return system_ops.main(argv)
    if command == "deps":
        import installations

        return installations.main(argv)
    raise safety.Refusal("UNVERIFIED_MUTATION_DISABLED", 2)


if __name__ == "__main__":
    sys.exit(safety.cli(main))
