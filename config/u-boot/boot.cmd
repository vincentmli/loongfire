# Traverse Ten64 board can boot EFI directly
# Redirect it to the EFI process already in the
# bootloader
# (Remove on release of the 1.x Ten64 firmwire package)
# (The EFI partition is the first partition on new and the second on older images)
if test "${board}" = "ten64"; then
	if load ${devtype} ${devnum}:1 ${kernel_addr_r} efi/boot/bootaa64.efi; then
		bootefi ${kernel_addr_r} ${fdt_addr_r};
	fi;
	if load ${devtype} ${devnum}:2 ${kernel_addr_r} efi/boot/bootaa64.efi; then
		bootefi ${kernel_addr_r} ${fdt_addr_r};
	fi;
fi;

if test ${boot_dev} = ""; then
	setenv boot_dev ${devtype}
fi;

if test ${boot_dev} = ""; then
	setenv boot_dev mmc;
fi;

if test ${dev_num} = ""; then
	setenv dev_num ${devnum}
	if test ${dev_num} = ""; then
		setenv dev_num 0;
	fi;
fi;

# This script is being loaded from the first partition of the disk which is
# the EFI partition (on older images that is /boot and the second partition
# is the EFI partition).
if test "${distro_bootpart}" = ""; then
	setenv script_partnum 1;
else
	setenv script_partnum ${distro_bootpart};
fi;

if test "${boot_part}" = ""; then
	setenv boot_part ${dev_num}:${script_partnum};
fi;

# Start GRUB from the EFI partition if this U-Boot is able to do so. That is
# the way to boot into the snapshots and it does not matter where the kernel
# is stored.
if load ${boot_dev} ${boot_part} ${kernel_addr_r} efi/boot/bootaa64.efi; then
	echo Starting GRUB from the EFI partition...;
	if fdt addr ${fdt_addr_r}; then
		bootefi ${kernel_addr_r} ${fdt_addr_r};
	else
		bootefi ${kernel_addr_r} ${fdtcontroladdr};
	fi;
fi;

# Import uEnv txt...
if load ${boot_dev} ${boot_part} ${kernel_addr_r} uEnv.txt; then
	echo Load uEnv.txt...;
	env import -t ${kernel_addr_r} ${filesize};
	if test "${uenvcmd}" = ""; then
		echo ...;
	else
		echo Boot with uEnv.txt...;
		run uenvcmd;
	fi;
fi;

# Otherwise boot the kernel directly. The kernel is either on the same
# partition as this script (older images) or in /boot on the root filesystem
# which is the partition behind the EFI partition.
if test -e ${boot_dev} ${boot_part} vmlinuz-${KVER}; then
	setenv kernel_part ${boot_part};
	setenv kernel_dir "";

	if test "${root_dev}" = ""; then
		setenv root_dev /dev/mmcblk0p3;
	fi;
else
	setexpr root_partnum ${script_partnum} + 1;
	setenv kernel_part ${dev_num}:${root_partnum};
	setenv kernel_dir /boot/;

	# Find the root filesystem if it has not been configured
	if test "${root_dev}" = ""; then
		part uuid ${boot_dev} ${kernel_part} root_partuuid;
		setenv root_dev PARTUUID=${root_partuuid};
	fi;
fi;

# for compatiblity reasons set DTBSUNXI if we run on sunxi
if test "${board}" = "sunxi"; then
	if test ${DTBSUNXI} = ""; then
		echo ...;
	else
		setenv fdtfile ${DTBSUNXI};
	fi;
fi;

load ${boot_dev} ${kernel_part} ${fdt_addr_r} ${kernel_dir}dtb-${KVER}/${fdtfile};

# Check if serial console is enabled
if test "${SERIAL-CONSOLE}" = "ON"; then
	if test ${console} = ""; then
		if test "${board}" = "rpi"; then
			if test ${cpu} = "armv8"; then
				# Use the UART the device tree routes to the pin header:
				# serial1 is the mini UART (ttyS1), serial0 the PL011 (ttyAMA0)
				setenv stdout_path;
				fdt addr ${fdt_addr_r};
				fdt get value stdout_path /chosen stdout-path;
				if test "${stdout_path}" = "serial1:115200n8"; then
					setenv console ttyS1,115200n8;
				else
					setenv console ttyAMA0,115200n8;
				fi;
			fi;
		else
			setenv console ttyS0,115200n8;
		fi;
	fi
	echo Set console to ${console};
	setenv bootargs console=${console} root=${root_dev} rootwait;
else
	echo Set console to tty1 ;
	setenv bootargs console=tty1 root=${root_dev} rootwait;
fi;

if test ${fdt_high} = ""; then
	setenv fdt_high ffffffff;
fi;

load ${boot_dev} ${kernel_part} ${kernel_addr_r} ${kernel_dir}vmlinuz-${KVER};

if test "${FDTCMDS}" = ""; then
	echo ;
else
	fdt addr ${fdt_addr_r};
	run FDTCMDS;
fi;

setenv ramdisk_addr -;
if load ${boot_dev} ${kernel_part} ${ramdisk_addr_r} ${kernel_dir}initramfs-${KVER}.img; then
	echo Initramfs loaded...;
	setenv ramdisk_addr ${ramdisk_addr_r}:${filesize};
elif load ${boot_dev} ${kernel_part} ${ramdisk_addr_r} ${kernel_dir}uInit-${KVER}; then
	echo Ramdisk loaded...;
	setenv ramdisk_addr ${ramdisk_addr_r};
else
	echo Ramdisk not loaded...;
fi;

booti ${kernel_addr_r} ${ramdisk_addr} ${fdt_addr_r};

booti ${kernel_addr_r} - ${fdt_addr_r};

# Recompile with:
# mkimage -C none -A arm -T script -d /boot/efi/boot.cmd /boot/efi/boot.scr 
