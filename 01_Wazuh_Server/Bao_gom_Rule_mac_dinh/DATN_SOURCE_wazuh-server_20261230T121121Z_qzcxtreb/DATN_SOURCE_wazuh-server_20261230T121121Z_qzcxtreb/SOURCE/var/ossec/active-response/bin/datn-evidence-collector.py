#!/usr/bin/env python3
import os
os.execv('/usr/bin/python3',['/usr/bin/python3','-B','-E','/opt/datn/datn-collector-v2/collector_prod.py','capture'])
