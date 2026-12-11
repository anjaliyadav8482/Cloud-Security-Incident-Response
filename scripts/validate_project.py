from pathlib import Path
import ast
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]

REQUIRED_FILES = [
    "README.md",
    "requirements.txt",
    "src/__init__.py",
    "src/s3_remediation.py",
    "src/security_group_remediation.py",
    "src/alert_handler.py",
    "cloudformation/security_monitoring.yaml",
    "documentation/INCIDENT_RESPONSE_RUNBOOK.md",
    "tests/test_remediation.py",
]

def main():
    print("\nCLOUD SECURITY PROJECT VALIDATION")
    print("=" * 40)

    errors = []

    print("\nChecking required files...")

    for file_name in REQUIRED_FILES:
        file_path = PROJECT_ROOT / file_name

        if file_path.exists():
            print(f"[PASS] {file_name}")
        else:
            print(f"[FAIL] {file_name}")
            errors.append(file_name)

    print("\nChecking Python syntax...")

    python_files = list((PROJECT_ROOT / "src").glob("*.py"))
    python_files += list((PROJECT_ROOT / "tests").glob("*.py"))

    for file_path in python_files:
        try:
            ast.parse(file_path.read_text(encoding="utf-8"))
            print(f"[PASS] {file_path.relative_to(PROJECT_ROOT)}")
        except SyntaxError as error:
            print(f"[FAIL] {file_path.name}: {error}")
            errors.append(str(file_path))

    print("\n" + "=" * 40)

    if errors:
        print("VALIDATION FAILED")
        print("Please correct the errors listed above.")
        sys.exit(1)

    print("VALIDATION SUCCESSFUL")
    print("All required files and Python syntax checks passed.")

if __name__ == "__main__":
    main()