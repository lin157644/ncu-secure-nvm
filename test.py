import errno
import os
from functools import partial
from typing import Callable

dir_path = os.path.dirname(os.path.realpath(__file__))

MOUNT_DIR = os.path.join(dir_path, "mnt")

to_path = partial(os.path.join, MOUNT_DIR)


class bcolors:
    HEADER = "\033[95m"
    OKBLUE = "\033[94m"
    OKCYAN = "\033[96m"
    OKGREEN = "\033[92m"
    WARNING = "\033[93m"
    FAIL = "\033[91m"
    ENDC = "\033[0m"
    BOLD = "\033[1m"
    UNDERLINE = "\033[4m"


class TestRunner:
    tests: list[Callable] = []

    def __init__(self) -> None:
        pass

    def run_all(self):
        """Run all tests in the test directory"""
        for test in self.tests:
            self.run_one(test)
        print(bcolors.ENDC)

    def run_one(self, test: Callable):
        """Run one test"""
        try:
            print(bcolors.OKGREEN + "\u2714 " + test.__doc__)
            test()
        except AssertionError as e:
            print(bcolors.FAIL + "\u2718 " + test.__doc__ + bcolors.WARNING)
            print(e)
        except Exception as e:
            print(bcolors.ENDC)
            raise e

    @classmethod
    def test(cls, func):
        cls.tests.append(func)

        def wrapper(ctx, /, *args, **kwargs):
            func(*args, **kwargs)

        return wrapper


@TestRunner.test
def create_file():
    """Create a file"""
    os.mknod(to_path("test1.txt"))
    assert os.path.exists(to_path("test1.txt"))
    assert os.path.isfile(to_path("test1.txt"))


@TestRunner.test
def read_file():
    """Read a file"""
    with open(to_path("test1.txt"), "r"):
        pass


@TestRunner.test
def write_file():
    """Write to a file"""
    with open(to_path("test1.txt"), "w") as f:
        f.write("Hello, World!")
    with open(to_path("test1.txt"), "r") as f:
        s = f.read()
        assert s == "Hello, World!", f.read()


@TestRunner.test
def append_file():
    """Append to a file"""
    with open(to_path("test1.txt"), "a") as f:
        f.write(" This is longer than one AES block.")
    with open(to_path("test1.txt"), "r") as f:
        s = f.read()
        assert s == "Hello, World! This is longer than one AES block.", s


@TestRunner.test
def overwrite_file():
    """Overwrite a file with shorter content"""
    with open(to_path("test1.txt"), "w") as f:
        f.write("new")
    with open(to_path("test1.txt"), "r") as f:
        s = f.read()
        assert s == "new", s


@TestRunner.test
def truncate_file():
    """Shrink and grow a file"""
    os.truncate(to_path("test1.txt"), 1)
    os.truncate(to_path("test1.txt"), 20)
    with open(to_path("test1.txt"), "rb") as f:
        s = f.read()
        assert s == b"n" + b"\0" * 19, s


@TestRunner.test
def long_name():
    """Reject a name that does not fit in the metadata"""
    try:
        os.mknod(to_path("a" * 255))
    except OSError as e:
        assert e.errno == errno.ENAMETOOLONG, e
    else:
        assert False, "255 character name was accepted"


@TestRunner.test
def create_dir():
    """Create a directory"""
    os.mkdir(to_path("testdir"))
    assert os.path.exists(to_path("testdir"))
    assert os.path.isdir(to_path("testdir"))


@TestRunner.test
def list_dir():
    """List a directory"""
    dirs = os.listdir(MOUNT_DIR)
    assert set(dirs) == {"testdir", "test1.txt"}, dirs


@TestRunner.test
def delete_file():
    """Delete a file"""
    os.remove(to_path("test1.txt"))
    assert not os.path.exists(to_path("test1.txt"))


@TestRunner.test
def delete_dir():
    """Delete a directory"""
    os.rmdir(to_path("testdir"))
    assert not os.path.exists(to_path("testdir"))


if __name__ == "__main__":
    runner = TestRunner()
    runner.run_all()
