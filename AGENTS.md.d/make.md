# makefile guidance

always be as short as possible. assume the program will always run on Linux.
never waste lines on realpath, mktemp, input validation, wrapper frameworks,
or generic flag plumbing. if a parameter will not change, don't let it be
a parameter.

always ask user for permission to create a PHONY target
