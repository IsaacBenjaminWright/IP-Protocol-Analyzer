Files included:
   - p3.py       : program for R1 (and probe counts for R2)
   - r2.pdf : writen answers for Requirement 2
   - readme.txt   : this file!

What p3.py does
   - Reads a pcap file
   - Locates packets inside different formats
   - Parses headers
   - Reconstructs each original probe “datagram” (deals with fragmentation).
   - Matches ICMP replies back to the probes:
   - Computes and prints:
       Source ip and dest ip
       Intermediate router IPs
       protocol values
       Ip fragmentation info
       averag RTT and standard deviation between source and each hop
       number of probes sent per TTL (R2)

How to run
       python3 p3.py <tracefile>.pcap
