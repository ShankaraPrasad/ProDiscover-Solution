# ProDiscover - Rule Based Malware Scanner

## Overview

ProDiscover is a simple rule-based malware detection program written in C.

The scanner checks files for suspicious patterns (signatures) defined in an external rules file. If a matching signature is found, the file is marked as potentially malicious.

## Features

- Rule-based malware detection
- External malware signature file (`rules.txt`)
- File scanning using binary mode
- Detection report generation
- Simple command-line interface
- Malware signature matching

## How It Works

The program follows these steps:

1. Loads malware detection rules from `rules.txt`
2. Takes a file path from the user
3. Reads the file contents
4. Searches for matching signatures
5. Displays detected threats
6. Saves results in `scan_report.txt`

## Project Structure

