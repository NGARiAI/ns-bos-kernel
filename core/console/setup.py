from setuptools import setup

setup(
    name="ns-bos-console",
    version="0.1.0",
    author="Bison Venture Partners LLC dba NGARI",
    author_email="support@ngari.ai",
    description="NGARi management console process",
    url="https://github.com/NGARiAI/ns-bos-kernel",
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: Apache Software License",
        "Operating System :: POSIX :: Linux",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
    # The `core.console` package is packaged from the repository root, two
    # levels up, and holds no `core.kernel`: the two wheels are installed in
    # separate environments. Packages are listed, not discovered.
    package_dir={"": "../.."},
    packages=["core", "core.console"],
    python_requires=">=3.10",
    install_requires=[
        "starlette==1.10.0; python_full_version >= '3.11'",
        "starlette==1.7.0; python_full_version < '3.11'",
        "uvicorn==0.54.0",
    ],
)
