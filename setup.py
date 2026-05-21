from setuptools import setup, find_packages

with open("requirements.txt") as f:
    required = [line.strip() for line in f if line.strip() and not line.startswith("#")]

with open("README.md", encoding="utf-8") as f:
    long_desc = f.read()

setup(
    name="scankey",
    version="1.0.0",
    description="Scan GitHub, Gitee, GitLab for exposed AI API keys",
    long_description=long_desc,
    long_description_content_type="text/markdown",
    author="Scankey",
    python_requires=">=3.10",
    packages=find_packages(),
    install_requires=required,
    entry_points={
        "console_scripts": [
            "scankey=scankey.cli:cli",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
)
