#! /bin/bash

set -e
if [[ $(uname -s) != Linux ]]; then
    echo "The angr 10 setup supports Linux hosts." >&2
    exit 1
fi
source common.sh
git submodule update --init --recursive
minimum_minor=13
interpreters=(python3 python3.15 python3.14 python3.13)
version=""
for interpreter in "${interpreters[@]}"; do
    if command -v "$interpreter" >/dev/null && "$interpreter" -c \
        'import sys; sys.exit(sys.version_info < (3, int(sys.argv[1])))' "$minimum_minor"; then
        version=$interpreter
        break
    fi
done
if [[ -z "$version" ]]; then
    echo "Python 3.${minimum_minor} or newer is required" >&2
    exit 1
fi
"$version" -m venv "${SYZGEN}"

sudo apt install clang-format flex bison libelf-dev libssl-dev
make -C libs/linux_hook/client getfd

source "${VIRTUAL_ENV}"
pip install -r requirements.txt
# The VM debugger uses this adapter for concrete memory and register access.
pip install git+https://github.com/angr/angr-targets.git
make -C libs -f Makefile.Linux

echo "Run source ${SYZGEN}/bin/activate to use the environment."
