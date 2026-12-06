# Anubis sha256 solver for the ESP32-S3 (ESP-IDF project).
#
#   . /path/to/esp-idf/export.sh
#   idf.py set-target esp32s3
#   idf.py build
#
# The firmware is plain C on top of ESP-IDF; there is no WASM/wazero anywhere.
cmake_minimum_required(VERSION 3.16)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(anubis-s3)
