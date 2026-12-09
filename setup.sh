#! /bin/bash

set -e
source common.sh
git submodule update --init --recursive

if [[ $(uname -s) == Darwin ]]; then
    minimum_minor=8
    interpreters=(python3 python3.9 python3.8)
else
    minimum_minor=13
    interpreters=(python3 python3.15 python3.14 python3.13)
fi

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

# OS specific
install_darwin_dependency () {
    brew install ldid
    brew install clang-format
    brew install cmake

    # install jtool2
    if [[ ! -f "jtool2.tgz" ]]; then
        curl -o jtool2.tgz http://www.newosxbook.com/tools/jtool2.tgz
        mkdir jtool2
        tar -xzf jtool2.tgz -C jtool2
    fi

    # install demumble
    if [[ ! -f "demumble-mac.zip" ]]; then
        # OR wget --no-check-certificate --content-disposition 
        curl -LJO https://github.com/nico/demumble/releases/download/v1.2.2/demumble-mac.zip
        unzip -o -d libs/ demumble-mac.zip
    fi
}

install_linux_dependency () {
    sudo apt install clang-format flex bison libelf-dev libssl-dev
    cd hooks/linux/client
    make getfd
    cd ../../../
}

UNAME_S=$(uname -s)
case ${UNAME_S} in
    Linux)
        echo "Detect Linux OS"
        OS="linux"
        install_linux_dependency
    ;;
    Darwin)
        echo "Detect Darwin OS"
        OS="darwin"
        install_darwin_dependency
    ;;
    *)
        echo "unknown" && exit 1
    ;;
esac

# install python dependencies
source ${VIRTUAL_ENV}
pip install -r requirements.txt

if [ "$OS" = "darwin" ]; then
    echo "installing custom cle..."
    # Install the patched build over the matching version from requirements.txt.
    git clone git@github.com:angr/cle.git
    git -C cle checkout -b dev 0eba8ae29f5f2386234dc252581bfce1b4994fac
    git -C cle apply "$WORKDIR/cle.patch"
    pip install --force-reinstall --no-deps ./cle
fi

# install angr-targets
echo "installing custom angr-targets..."
git clone git@github.com:angr/angr-targets.git
cd angr-targets
pip install -e .
cd ..

cd libs
make -f Makefile.${UNAME_S}
cd ..

echo run "source ${SYZGEN}/bin/active" to set up the env
if [ $OS = "darwin" ]; then
    echo "Please use xcode to build kcov and macOS-tools"
fi
