# Zeek and JA4: A Practical Introduction

This document discuses Zeek and JA4 and provides an example of using the combination for network security. 

### Background

JA4+ is a collection of network fingerprinting tools. By examining packet data, such as tls version, cipher suites used and extensions, it is possible to have an idea of the application used to make the connection. This is useful information and can be used in scenarios from forensics to threat hunting. 

Zeek is an open source network security tool that efficiently examines and logs network traffic. There is a Zeek package that integrates JA4+ with Zeek. I tried it out want was quite impressed. The focus of this document is on the TLS Client Fingerprint. 

### Establishing the Baseline

Zeek collects a large volume of data by examining network traffic. To effectively use the tool, it is imperative to know your environment. You need to know what is normal so you can identify what is abnormal. The same is true for getting value out of JA4+.

JA4 fingerprints are stored in current/ssl.log and [date]/ssl.[time range].log.gz . This is an example ssl.log entry:

`{`
  `"ts": 1711144817.913707,`
  `"uid": "CgZspS1Wd3ZH1iqDzd",`
  `"id.orig_h": "192.XX.XX.XX",`
  `"id.orig_p": 34464,`
  `"id.resp_h": "192.XX.XX.XX",`
  `"id.resp_p": 443,`
  `"version": "TLSv13",`
  `"cipher": "TLS_AES_128_GCM_SHA256",`
  `"curve": "x25519",`
  `"server_name": "api.github.com",`
  `"resumed": false,`
  `"established": true,`
  `"ssl_history": "CsiI",`
  `"ja4": "t13d1713h2_5b57614c22b0_f81080dfc557"`
`}`


The first thing I wanted to establish was how many unique JA4 fingerprints were on my network:

`zcat 2024-03-*/ssl.*.log.gz | jq .ja4 | sort -n | uniq | wc -l`

The answer I got was 339! This is a small network, less than 20 devices. Each device, though, has several different applications that utilize tls. For example, just think of all the apps on your phone that connect to the internet. Since this network contains phones, multiple operating systems, and IoT devices, it is not surprising to have that many unique signatures. 

To narrow it down a bit, I focused on a device primarily used for streaming. This is done by selecting records matching the orgin host field and pulling the ja4 signature from there:

`zcat 2024-03-*/ssl.*.log.gz | jq -r 'select( .["id.orig_h"] == "192.XX.XX.XX" ) | .[“ja4”]' | sort -n | uniq | wc -l`

That resulted in 13 unique signatures. That is a little more manageable. Further filtering can still be done. Since this is a MacOS device, there are many operating system background processes that connect to Apple services. Lets filter those out by pulling the server host name and disregard anything that is connecting to apple or icloud. The following command pulls both the ja4 fingerprint and server host name onto a single line. Then reverse grep is used to filter. Then awk is used to only pull the ja4 fingerprint, which is in the first position in the list. 

`zcat 2024-03-*/ssl.*.log.gz | jq -jr 'select( .["id.orig_h"] == "192.XX.XX.XX")| .[“ja4”], "  ", .server_name, "\n"' | grep -v apple | grep -v icloud | awk '{print}' | sort -n | uniq | wc -l`

Now I am down to 8 unique signatures. By looking at the browser history on the device and the server host name, I can deduce the signatures that belong to chrome. Filtering those out, I am left only with the signatures that belong to spotify:

`zcat 2024-03-*/ssl.*.log.gz | jq -jr 'select( .["id.orig_h"] == "192.XX.XX.XX" and .["ja4"] !="t13d1517h2_8daaf6152771_b1ff8ab2d16f" and .["ja4"] !="t13d1517h2_8daaf6152771_b0da82dd1658" and .["ja4"] != "t13d1516h2_8daaf6152771_02713d6af862")| .["ja4"], "  ", .server_name, "\n"' | grep -v apple | grep -v icloud | sort -n | uniq`

That is a lot of steps for one device. Applying this to a corporate network would be harder, especially if there is a diversity of operating systems and browsers. The more managed the network and the devices are, the task would be easier. Still, it would take significant effort to have a fingerprint for every device and application.

## A Quicker Approach to Baseline

Another approach for setting the baseline is to assume that the current state of the network today is just fine. That is, every application that is allowed today is safe. Of course, there are dangers with this assumption, but it will enable a quicker establishment of a baseline. 

## Using the Baseline to Detect the Unusual

First I put the unique fingerprints in a file:

`zcat 2024-03-*/ssl.*.log.gz | jq -r '.["ja4"]' | sort -n | uniq > /home/jed/current_ja4`

Then I can use awk to get me started on a jq filter:

`cat /home/jed/current_ja4 | awk '{print" and .[\"ja4\"] != \"""\" "}' | tr -d > /home/jed/known_filter.jq`

Then I can add select( at the beginning and | .["ja4"] at the end to have a complete filter. By reading the filter into jq, I can determine if there were any changes with the applications that are making connections.  The following command checks the month of March

`zcat 2024-03-*/ssl.*.log.gz | jq -r  -f /home/jed/known_filter.jq`

The query is not efficient but it produces the desired results. Deployment of a simmilar concept with a larger data set would require something like the ELK stack. The other option, is to script zeek to notify when new ja4 fingerprints appear on the network. 

## Summary

JA4+ and Zeek make a powerful combination when lanalyzing encrypted network traffic. The addition of the JA4 field in the ssl.log provides another data point for forensic investigators and network defenders. 



[1] https://github.com/FoxIO-LLC/ja4/blob/main/README.md
[2] https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md
[3] https://zeek.org
