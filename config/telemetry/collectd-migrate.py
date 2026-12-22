#!/usr/bin/python3
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2026 - IPFire Team  <info@ipfire.org>                         #
#                                                                             #
# This program is free software: you can redistribute it and/or modify        #
# it under the terms of the GNU General Public License as published by        #
# the Free Software Foundation, either version 3 of the License, or           #
# (at your option) any later version.                                         #
#                                                                             #
# This program is distributed in the hope that it will be useful,             #
# but WITHOUT ANY WARRANTY; without even the implied warranty of              #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the               #
# GNU General Public License for more details.                                #
#                                                                             #
# You should have received a copy of the GNU General Public License           #
# along with this program.  If not, see <http://www.gnu.org/licenses/>.       #
#                                                                             #
###############################################################################

import fnmatch
import math
import os
import os.path
import pathlib
import re
import rrdtool
import shutil
import subprocess
import tempfile

# Default step
STEP = 60

# Default RRAs
DEFAULT_RRAS = (
	"RRA:AVERAGE:0.10:1m:14d",
	"RRA:MIN:0.10:1m:14d",
	"RRA:MAX:0.10:1m:14d",
	"RRA:AVERAGE:0.10:1h:18M",
	"RRA:MIN:0.10:1h:18M",
	"RRA:MAX:0.10:1h:18M",
	"RRA:AVERAGE:0.10:1d:10y",
	"RRA:MIN:0.10:1d:10y",
	"RRA:MAX:0.10:1d:10y",
)

RRD_DIR       = pathlib.Path("/var/log/rrd")
TELEMETRY_DIR = pathlib.Path("/var/lib/telemetry")
COLLECTD_DIR  = RRD_DIR / "collectd/localhost"

# telemetryd is running as this user and must be able to write the databases
TELEMETRY_USER = "telemetry"

# Patterns to find the fields and values in the XML
NAME  = re.compile(r"<name>\s*(\S+)\s*</name>")
ROW   = re.compile(r"<row>(.*)</row>")
VALUE = re.compile(r"<v>\s*([^<]*?)\s*</v>")

# Patterns to find the state of the data sources and archives
XML_STEP        = re.compile(r"<step>\s*(\d+)\s*</step>")
XML_LASTUPDATE  = re.compile(r"<lastupdate>\s*(\d+)\s*</lastupdate>")
XML_PDP_PER_ROW = re.compile(r"<pdp_per_row>\s*(\d+)\s*</pdp_per_row>")
XML_STATE       = re.compile(r"<(last_ds|value|primary_value|secondary_value|unknown_datapoints)>[^<]*</\1>")

# The sensors that belong to a processor (like telemetryd)
PROCESSOR_SENSORS = (
	"coretemp-*",
	"k10temp-*",
	"k8temp-*",
	"via_cputemp-*",
)

# The sensors that measure the temperature of the system, the best first (like telemetryd)
SYSTEM_SENSORS = (
	"pch_*",
	"nct6*-systin",
)

CPU_FIELDS = {
	"user"   : "user",
	"nice"    : "nice",
	"sys"     : "system",
	"idle"    : "idle",
	"wait"    : "wait",
	"irq"     : "interrupt",
	"softirq" : "softirq",
	"steal"   : "steal",
}

class RRD(object):
	"""
		An RRD file of collectd which can be modified before it is migrated.

		Files are never loaded into memory. Any changes are applied row by row
		while the file is being written so that this works on small systems.
	"""
	def __init__(self, path):
		self.path = COLLECTD_DIR / path

		# Changes that will be applied when the file is written
		self.changes = []

	def __str__(self):
		return "%s" % self.path

	def transform(self, field, callback):
		"""
			Calls the callback for each value of the field
		"""
		self.changes.append((field, None, callback))

	def aggregate(self, field, rrds, callback):
		"""
			Called to aggregate values across multiple RRDs
		"""
		self.changes.append((field, rrds, callback))

	@staticmethod
	def ds_names(path):
		"""
			Returns the names of all data sources of the RRD file
		"""
		output = subprocess.check_output(["rrdtool", "info", "%s" % path], text=True)

		return re.findall(r"^ds\[(.+)\]\.index = ", output, re.MULTILINE)

	@staticmethod
	def resolve(path, field):
		"""
			collectd has named the data source of the same type differently
			depending on which version has created the file (e.g. "ping" or
			"value"). If a file has only one data source, that is the one we want.
		"""
		names = RRD.ds_names(path)

		if field not in names and len(names) == 1:
			return names[0]

		return field

	@staticmethod
	def dump(path):
		"""
			Returns the RRD file in XML format line by line
		"""
		p = subprocess.Popen(["rrdtool", "dump", "%s" % path],
			stdout=subprocess.PIPE, text=True)

		yield from p.stdout

		if p.wait():
			raise RuntimeError("Failed to dump %s" % path)

	@staticmethod
	def rows(path):
		"""
			Returns the values of all rows of the RRD file
		"""
		for line in RRD.dump(path):
			row = ROW.search(line)
			if row:
				yield [float(v) for v in VALUE.findall(row.group(1))]

	@staticmethod
	def format_result(result):
		if result is None:
			return "NaN"
		elif math.isnan(result):
			return "NaN"
		else:
			return "%.10e" % result

	# Write the RRD file
	def write(self, path):
		"""
			Writes the RRD file to the given path
		"""
		# Read the rows of all other RRDs alongside
		others = {
			id(rrds) : [RRD.rows(rrd.path) for rrd in rrds]
				for field, rrds, callback in self.changes if rrds
		}

		# The names of the fields
		fields = []

		# Find the actual names of the fields that are being changed
		changes = [(RRD.resolve(self.path, field), rrds, callback)
			for field, rrds, callback in self.changes]

		# The fields that are being changed
		changed = set(field for field, rrds, callback in changes)

		# The index of the data source whose state is being read
		ds = -1

		step = lastupdate = pdp_per_row = None

		# Run rrdtool
		p = subprocess.Popen(
			["rrdtool", "restore", "--force-overwrite", "-", path],
			stdin=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
		)

		for line in self.dump(self.path):
			# Collect the names of all fields (they come before any rows)
			name = NAME.search(line)
			if name:
				fields.append(name.group(1))

			# Remember what we need to know about the state
			m = XML_STEP.search(line)
			if m:
				step = int(m.group(1))

			m = XML_LASTUPDATE.search(line)
			if m:
				lastupdate = int(m.group(1))

			m = XML_PDP_PER_ROW.search(line)
			if m:
				pdp_per_row = int(m.group(1))

			# Every data source has its state in the header and in every archive
			if "<cdp_prep>" in line:
				ds = -1
			elif "<ds>" in line:
				ds += 1

			# rrdtool keeps the last value and what it has collected for the
			# current step and the current row of each archive. These are in the
			# unit of collectd, or only those of the first RRD if we aggregate.
			# telemetryd would continue from there and create a spike, which is
			# why we throw away the state of everything that we are changing.
			state = XML_STATE.search(line)
			if state and 0 <= ds < len(fields) and fields[ds] in changed:
				tag = state.group(1)

				# The next value has nothing to compare against
				if tag == "last_ds":
					value = "U"

				# The steps of the current row that have passed are unknown now
				elif tag == "unknown_datapoints":
					value = "%s" % ((lastupdate // step) % pdp_per_row)

				else:
					value = "NaN"

				line = "%s<%s>%s</%s>%s" % (line[:state.start()], tag, value, tag, line[state.end():])

			row = ROW.search(line)

			# Apply all changes to each row
			if row:
				values = [float(v) for v in VALUE.findall(row.group(1))]

				for field, rrds, callback in changes:
					i = fields.index(field)

					# Transform the value
					if rrds is None:
						values[i] = callback(values[i])

					# Aggregate the values of all RRDs
					else:
						values[i] = callback([values[i]] + [next(rows)[i] for rows in others[id(rrds)]])

				line = "%s<row>%s</row>%s" % (
					line[:row.start()],
					"".join("<v>%s</v>" % self.format_result(v) for v in values),
					line[row.end():],
				)

			p.stdin.write(line)

		# Send the XML document to rrdtool
		_, stderr = p.communicate()

		# Fail if not successful
		if p.returncode:
			raise RuntimeError("Failed to restore the XML to %s: %s" % (path, stderr))


class Converter(object):
	def __init__(self, step=STEP):
		self.sources = []
		self.args = []

		# Step
		self.step = step

	def add_ds(self, name, type, *, min=None, max=None, source=None, source_field="value"):
		"""
			Adds a new data source
		"""
		migrate = ""

		if min is None:
			min = "U"

		if max is None:
			max = "U"

		if isinstance(source, str):
			source = COLLECTD_DIR / source

		# Add the source (if given and if collectd has collected this)
		if source and exists(source):
			# Use the name of the only data source if the file has called it differently
			source_field = RRD.resolve(source.path if isinstance(source, RRD) else source, source_field)

			# Store the source
			self.sources.append(source)

			migrate = "=%s[%s]" % (source_field, len(self.sources))

		# Add the data source
		self.args.append("DS:%s%s:%s:%s:%s:%s" % (name, migrate, type, self.step * 2, min, max))

	def write(self, path):
		"""
			Main function that will write the new file
		"""
		path = TELEMETRY_DIR / path

		# Skip if there is nothing to migrate
		if not self.sources:
			print("Skipping %s: collectd has not collected anything" % path)
			return

		# Never replace anything that telemetryd has written
		if path.exists():
			print("Skipping %s: The database exists already" % path)
			return

		print("Writing %s" % path)

		# Objects are stored in the directory of their source
		if not path.parent == TELEMETRY_DIR:
			path.parent.mkdir(exist_ok=True)
			shutil.chown(path.parent, TELEMETRY_USER, TELEMETRY_USER)

		with tempfile.TemporaryDirectory() as tmp:
			args = [
				# Output file
				"%s" % path,

				# Step
				"--step", "%s" % self.step,

				# rrdtool will start at the last update of the sources. Don't set
				# any other start because it won't copy any data otherwise.
			]

			# Append all sources
			for i, source in enumerate(self.sources):
				if isinstance(source, RRD):
					filename = os.path.join(tmp, "source-%s.rrd" % i)

					# Export the source
					source.write(filename)

					# Work with the temporary path now
					source = filename

				args.append("--source=%s" % source)

			# Add all custom arguments
			args += self.args

			# Add all default RRAs
			args += DEFAULT_RRAS

			# Run the command
			rrdtool.create(*args)

		# Allow telemetryd to write to the database
		shutil.chown(path, TELEMETRY_USER, TELEMETRY_USER)

def exists(source):
	"""
		Returns True if the source exists
	"""
	if isinstance(source, RRD):
		return True

	return pathlib.Path(source).exists()

def block_get_property(name, key):
	try:
		output = subprocess.check_output(["udevadm", "info", "--query=property",
			"--name=%s" % name, "--property=%s" % key], text=True, stderr=subprocess.DEVNULL)

	# The device might not exist any more
	except subprocess.CalledProcessError:
		return None

	# Return the value we want only
	for line in output.splitlines():
		key, _, value = line.partition("=")

		return value

def sensors_labels():
	"""
		collectd has named all sensors after their feature (e.g. "temp1"), but
		telemetryd is using their label (e.g. "Core 0").

		Returns a dictionary with the labels of all features of all chips.
	"""
	labels = {}

	try:
		output = subprocess.check_output(["sensors", "-u"],
			text=True, stderr=subprocess.DEVNULL)
	except (FileNotFoundError, subprocess.CalledProcessError):
		return labels

	chip = label = None

	for line in output.splitlines():
		# An empty line ends the chip
		if not line:
			chip = label = None

		# The chip comes first
		elif chip is None:
			chip = line

		# The values of the feature are indented (e.g. "  temp1_input: 42.000")
		elif line.startswith(" "):
			subfeature, _, value = line.strip().partition(":")
			feature, _, subtype = subfeature.partition("_")

			if label and subtype == "input":
				labels[(chip, feature)] = label

		# The label of the next feature (e.g. "Core 0:")
		elif line.endswith(":"):
			label = line.removesuffix(":")

	return labels

def sensors_object(chip, label):
	"""
		Returns the object of a sensor like telemetryd does
	"""
	name = "%s-%s" % (chip, label)

	# Convert to lower-case
	name = name.lower()

	# Replace whitespace and some special characters with dashes
	for c in "/:":
		name = name.replace(c, "-")

	return "".join(("-" if c.isspace() else c) for c in name)

def temperature_average(values):
	"""
		Returns the average of all temperatures in Kelvin (ignoring unknown values)
	"""
	values = [v for v in values if not math.isnan(v)]

	if not values:
		return None

	return sum(values) / len(values) + 273.15

def temperature_stddev(values):
	"""
		Returns how far the temperatures are apart (ignoring unknown values)
	"""
	values = [v for v in values if not math.isnan(v)]

	if not values:
		return None

	mean = sum(values) / len(values)

	return math.sqrt(sum((v - mean) ** 2 for v in values) / len(values))

def main():
	#
	# Processor
	#
	cpus = sorted(COLLECTD_DIR.glob("cpu-*"))

	if cpus:
		c = Converter()

		# Aggregate all CPU cores
		for field, collectd_name in CPU_FIELDS.items():
			# Fetch all CPU cores
			rrds = [
				RRD(cpu / ("cpu-%s.rrd" % collectd_name)) for cpu in cpus
					if (cpu / ("cpu-%s.rrd" % collectd_name)).exists()
			]

			# Skip if collectd did not collect this
			if not rrds:
				continue

			# Select the first CPU
			cpu0 = rrds.pop(0)

			# If there are any CPUs left, let's aggregate
			if rrds:
				cpu0.aggregate("value", rrds, lambda vs: sum(vs))

			# Store the data
			c.add_ds(field, "DERIVE", min=0, source=cpu0)

		# Write the final RRD file
		c.write("processor.rrd")

	#
	# cpufreq
	#
	for path in COLLECTD_DIR.glob("cpufreq-*"):
		cpu = path.name.removeprefix("cpufreq-")

		c = Converter()
		c.add_ds("freq_cur", "GAUGE", min=0, source=path / "cpufreq.rrd")
		c.add_ds("total_trans", "DERIVE", min=0, source=path / "transitions.rrd")
		c.write("cpufreq/%s.rrd" % cpu)

	#
	# Load Average
	#
	c = Converter()
	c.add_ds("load1", "GAUGE", min=0, source="load/load.rrd", source_field="shortterm")
	c.add_ds("load5", "GAUGE", min=0, source="load/load.rrd", source_field="midterm")
	c.add_ds("load15", "GAUGE", min=0, source="load/load.rrd", source_field="longterm")
	c.write("loadavg.rrd")

	#
	# Memory
	#
	if (COLLECTD_DIR / "memory").exists():
		c = Converter()

		# collectd does not store the total memory, but everything adds up to it
		total = RRD("memory/memory-used.rrd")
		total.aggregate("value", [
			RRD("memory/memory-free.rrd"),
			RRD("memory/memory-buffered.rrd"),
			RRD("memory/memory-cached.rrd"),
			RRD("memory/memory-slab_recl.rrd"),
			RRD("memory/memory-slab_unrecl.rrd"),
		], lambda vs: sum(vs))
		c.add_ds("mem_total", "GAUGE", min=0, source=total)

		c.add_ds("mem_free", "GAUGE", min=0, source="memory/memory-free.rrd")

		# The available memory is what is free or can be reclaimed
		available = RRD("memory/memory-free.rrd")
		available.aggregate("value", [
			RRD("memory/memory-buffered.rrd"),
			RRD("memory/memory-cached.rrd"),
			RRD("memory/memory-slab_recl.rrd"),
		], lambda vs: sum(vs))
		c.add_ds("mem_available", "GAUGE", min=0, source=available)

		c.add_ds("cached", "GAUGE", min=0, source="memory/memory-cached.rrd")
		c.add_ds("buffers", "GAUGE", min=0, source="memory/memory-buffered.rrd")
		c.add_ds("sreclaimable", "GAUGE", min=0, source="memory/memory-slab_recl.rrd")
		c.add_ds("sunreclaimable", "GAUGE", min=0, source="memory/memory-slab_unrecl.rrd")

		# Swap
		if (COLLECTD_DIR / "swap").exists():
			swap = RRD("swap/swap-used.rrd")
			swap.aggregate("value", [
				RRD("swap/swap-free.rrd"),
				RRD("swap/swap-cached.rrd"),
			], lambda vs: sum(vs))
			c.add_ds("swap_total", "GAUGE", min=0, source=swap)

			c.add_ds("swap_free", "GAUGE", min=0, source="swap/swap-free.rrd")

			# collectd counted pages, but telemetryd counts bytes
			pagesize = os.sysconf("SC_PAGESIZE")

			for field in ("in", "out"):
				if not (COLLECTD_DIR / "swap" / ("swap_io-%s.rrd" % field)).exists():
					continue

				swap_io = RRD("swap/swap_io-%s.rrd" % field)
				swap_io.transform("value", lambda v: v * pagesize)
				c.add_ds("swap_%s" % field, "DERIVE", min=0, source=swap_io)

		c.write("memory.rrd")

	#
	# Latency
	#
	if (COLLECTD_DIR / "ping").exists():
		c = Converter()

		# Convert latency to seconds first
		latency = RRD("ping/ping-gateway.rrd")
		latency.transform("value", lambda v: v / 1000)
		c.add_ds("latency", "GAUGE", min=0, source=latency)

		# Convert stddev to seconds, too
		stddev = RRD("ping/ping_stddev-gateway.rrd")
		stddev.transform("value", lambda v: v / 1000)
		c.add_ds("stddev", "GAUGE", min=0, source=stddev)

		# Convert the loss into percent
		loss = RRD("ping/ping_droprate-gateway.rrd")
		loss.transform("value", lambda v: v * 100)
		c.add_ds("loss", "GAUGE", min=0, source=loss)

		# Write the output
		c.write("legacy-gateway-latency4.rrd")

	#
	# Connection Tracking
	#
	c = Converter()
	c.add_ds("count", "GAUGE", min=0, source="conntrack/conntrack.rrd")
	c.add_ds("max", "GAUGE", min=0, source="conntrack/conntrack-max.rrd")
	c.write("conntrack.rrd")

	# Disk
	for path in COLLECTD_DIR.glob("disk-*"):
		name = path.name.removeprefix("disk-")

		# Fetch the serial
		serial = block_get_property(name, "ID_SERIAL")

		# Skip if we could not find the serial
		if not serial:
			continue

		# Create a new converter
		c = Converter()

		# Parse the original RRD
		disk = RRD(path / "disk_octets.rrd")

		# Convert read bytes to sectors
		disk.transform("read", lambda v: v / 512)
		c.add_ds("read_sectors", "DERIVE", min=0, source=disk, source_field="read")

		# Convert written bytes to sectors
		disk.transform("write", lambda v: v / 512)
		c.add_ds("write_sectors", "DERIVE", min=0, source=disk, source_field="write")

		# Add the temperature
		file = RRD_DIR / ("hddtemp-%s.rrd" % name)
		if file.exists():
			hddtemp = RRD(file)
			hddtemp.transform("temperature", lambda v: v + 273.15)

			# Add it to the output RRD
			c.add_ds("temperature", "GAUGE", min=0,
				source=hddtemp, source_field="temperature")

		# Write to disk
		c.write("disk/%s.rrd" % serial)

	# Interfaces
	for path in COLLECTD_DIR.glob("interface-*"):
		name = path.name.removeprefix("interface-")

		# Create a new converter
		c = Converter()

		# Bytes Received/Transmitted
		c.add_ds("rx_bytes", "DERIVE", min=0, source=path / "if_octets.rrd", source_field="rx")
		c.add_ds("tx_bytes", "DERIVE", min=0, source=path / "if_octets.rrd", source_field="tx")

		# Packets Received/Transmitted
		c.add_ds("rx_packets", "DERIVE", min=0, source=path / "if_packets.rrd", source_field="rx")
		c.add_ds("tx_packets", "DERIVE", min=0, source=path / "if_packets.rrd", source_field="tx")

		# Errors
		c.add_ds("rx_errors", "DERIVE", min=0, source=path / "if_errors.rrd", source_field="rx")
		c.add_ds("tx_errors", "DERIVE", min=0, source=path / "if_errors.rrd", source_field="tx")

		# Dropped Packets
		c.add_ds("rx_dropped", "DERIVE", min=0, source=path / "if_dropped.rrd", source_field="rx")
		c.add_ds("tx_dropped", "DERIVE", min=0, source=path / "if_dropped.rrd", source_field="tx")

		# Write to disk
		c.write("interface/%s.rrd" % name)

	# OpenVPN Net-to-Net Connections
	for path in COLLECTD_DIR.glob("openvpn-*-n2n"):
		name = path.name.removeprefix("openvpn-").removesuffix("-n2n")

		# Create a new converter
		c = Converter()

		# Bytes Received/Transmitted
		c.add_ds("rx_bytes", "DERIVE", min=0, source=path / "if_octets-traffic.rrd", source_field="rx")
		c.add_ds("tx_bytes", "DERIVE", min=0, source=path / "if_octets-traffic.rrd", source_field="tx")

		# collectd has not collected what has gone in and out of the tunnel, but
		# telemetryd needs all data sources to be present to render the graph
		c.add_ds("rx_payload", "DERIVE", min=0)
		c.add_ds("tx_payload", "DERIVE", min=0)

		# Write to disk
		c.write("openvpn-n2n/%s.rrd" % name)

	# OpenVPN Roadwarrior Clients (collectd named them after their common name)
	for path in COLLECTD_DIR.glob("openvpn-*"):
		if not (path / "if_octets.rrd").exists():
			continue

		name = path.name.removeprefix("openvpn-")

		c = Converter()

		# Bytes Received/Transmitted
		c.add_ds("rx_bytes", "DERIVE", min=0, source=path / "if_octets.rrd", source_field="rx")
		c.add_ds("tx_bytes", "DERIVE", min=0, source=path / "if_octets.rrd", source_field="tx")

		# telemetryd replaces any spaces in the common name
		c.write("openvpn/%s.rrd" % name.replace(" ", "-"))

	# nftables/iptables
	comments = {}

	# Find all rules by their comment in all chains
	for path in COLLECTD_DIR.glob("iptables-*"):
		for file in path.glob("ipt_packets-*.rrd"):
			comment = file.stem.removeprefix("ipt_packets-")

			comments.setdefault(comment, []).append(path)

	for comment, paths in comments.items():
		c = Converter()

		# telemetryd adds up all rules with the same comment
		for field in ("packets", "bytes"):
			rrds = [RRD(path / ("ipt_%s-%s.rrd" % (field, comment))) for path in paths]

			# Select the first rule
			rrd = rrds.pop(0)

			# If there are any rules left, let's aggregate
			if rrds:
				rrd.aggregate("value", rrds, lambda vs: sum(vs))

			c.add_ds(field, "DERIVE", min=0, source=rrd)

		# telemetry needs the comment to be uppercase only
		comment = comment.upper()

		# Write for nftables and iptables
		c.write("nftables/%s.rrd" % comment)
		c.write("iptables/%s.rrd" % comment)

	# Sensors
	labels = sensors_labels()

	SENSORS = {
		# collectd    : (telemetryd, convert)
		"temperature" : ("sensors-temp",  lambda v: v + 273.15),
		"fanspeed"    : ("sensors-fan",   None),
		"voltage"     : ("sensors-input", None),
	}

	for path in COLLECTD_DIR.glob("sensors-*"):
		chip = path.name.removeprefix("sensors-")

		for type, (source, convert) in SENSORS.items():
			for file in path.glob("%s-*.rrd" % type):
				feature = file.stem.removeprefix("%s-" % type)

				# Find the label (libsensors uses the feature if there is no label)
				label = labels.get((chip, feature), feature)

				# Parse the RRD
				rrd = RRD(file)

				# Convert the value
				if convert:
					rrd.transform("value", convert)

				c = Converter()
				c.add_ds("current", "GAUGE", min=0, source=rrd)

				# Write to disk
				c.write("%s/%s.rrd" % (source, sensors_object(chip, label)))

	# Processor Temperature
	for path in COLLECTD_DIR.glob("sensors-*"):
		chip = path.name.removeprefix("sensors-")

		# Skip anything that does not belong to a processor
		if not any(fnmatch.fnmatch(chip, p) for p in PROCESSOR_SENSORS):
			continue

		files = sorted(path.glob("temperature-*.rrd"))
		if not files:
			continue

		c = Converter()

		# The average of all sensors of the processor
		average = RRD(files[0])
		average.aggregate("value", [RRD(f) for f in files[1:]], temperature_average)
		c.add_ds("average", "GAUGE", min=0, source=average)

		# How far they are apart
		stddev = RRD(files[0])
		stddev.aggregate("value", [RRD(f) for f in files[1:]], temperature_stddev)
		c.add_ds("stddev", "GAUGE", min=0, source=stddev)

		c.write("processor-temperature/%s.rrd" % chip)

	# System Temperature (from the best sensor)
	sensors = []

	for path in COLLECTD_DIR.glob("sensors-*"):
		chip = path.name.removeprefix("sensors-")

		for file in sorted(path.glob("temperature-*.rrd")):
			feature = file.stem.removeprefix("temperature-")
			label = labels.get((chip, feature), feature)
			name = sensors_object(chip, label)

			for priority, pattern in enumerate(SYSTEM_SENSORS):
				if fnmatch.fnmatch(name, pattern):
					sensors.append((priority, name, file))
					break

	if sensors:
		priority, name, file = min(sensors)

		temperature = RRD(file)
		temperature.transform("value", lambda v: v + 273.15)

		c = Converter()
		c.add_ds("current", "GAUGE", min=0, source=temperature)
		c.write("system-temperature.rrd")

# Call main()
main()
