from dparse.parser import setuptools_parse_requirements_backport as _parse_requirements
from collections import namedtuple
import click
import sys
import json
import os
Package = namedtuple("Package", ["key", "version"])
RequirementFile = namedtuple("RequirementFile", ["path"])


def read_vulnerabilities(fh):
    return json.load(fh)


def iter_lines(fh, lineno=0):
    for line in fh.readlines()[lineno:]:
        yield line


def parse_line(line):
    if line.startswith('-e') or line.startswith('http://') or line.startswith('https://'):
        if "#egg=" in line:
            line = line.split("#egg=")[-1]
    if ' --hash' in line:
        line = line.split(" --hash")[0]
    return _parse_requirements(line)


def read_requirements(fh, resolve=False):
    """
    Reads requirements from a file like object and (optionally) from referenced files.
    :param fh: file like object to read from
    :param resolve: boolean. resolves referenced files.
    :return: generator
    """
    for line in iter_lines(fh):
        line = line.strip()
        
        # Skip empty lines and comments
        if not line or line.startswith('#'):
            continue
            
        # Handle referenced requirement files
        if line.startswith('-r ') or line.startswith('--requirement '):
            if resolve:
                # Extract the file path
                if line.startswith('-r '):
                    ref_file_path = line[3:].strip()
                else:  # --requirement
                    ref_file_path = line[13:].strip()
                
                try:
                    with open(ref_file_path, 'r') as ref_fh:
                        # Recursively read the referenced file
                        for req in read_requirements(ref_fh, resolve=True):
                            yield req
                except (IOError, OSError):
                    # If file can't be opened, yield a RequirementFile object
                    yield RequirementFile(path=ref_file_path)
            else:
                # If not resolving, just yield the file reference
                if line.startswith('-r '):
                    ref_file_path = line[3:].strip()
                else:
                    ref_file_path = line[13:].strip()
                yield RequirementFile(path=ref_file_path)
            continue
        
        # Handle other pip options that should be skipped
        if line.startswith('-') and not line.startswith('-e'):
            continue
            
        # Parse the requirement line
        try:
            parsed_reqs = parse_line(line)
            for req in parsed_reqs:
                if req and hasattr(req, 'name') and req.name:
                    yield req
        except Exception:
            # Skip lines that can't be parsed
            continue
