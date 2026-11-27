from sentinel import __version__
from sentinel.commands import run
from sentinel.display import banner
from sentinel.database import initialize



def main():
    initialize()
    banner(__version__)
    run()



if __name__ == "__main__":
    main()


# Author: nastylex
