"""ARP/DNS attack program.

Pins the internet-facing local network, discovers every device on that local
subnet, supervises multi-target ARP/DNS workers, reports packet-based
observations, and restores every attack-owned change. There is no config file
and nothing is configured about the attacked device.

Laboratory use only (Lab on Offensive Computer Security, FSB group 35). The
package is read-only until Preflight has pinned a network and Identify has
freshly confirmed the target set.
"""

__all__ = ["__version__"]

__version__ = "2.0.0"
