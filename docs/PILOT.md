# NetSentinel network inventory pilot

The pilot consists of two visits to a small business. At the first visit, deliver an inventory of the devices you observed. At the second, review what changed and agree on actions with the IT lead. Use a NetSentinel version that has passed [native desktop acceptance](DEVELOPMENT.md#native-desktop-acceptance).

## Before the first visit

- Confirm the site, authorized network segments and ports, exclusions, schedule for both visits, and known devices you will use to verify the inventory. Put the agreement in writing with the IT lead.
- Agree on who will receive the report and CSV, how you will deliver them, and how long you will retain the files and local scan history. Store pilot data in the environment agreed with the client.
- Record the NetSentinel version, the computer you will use for both visits, and the follow-up date.

## Visit 1 · Initial inventory

1. Open **Scan** as a standard user. Enter the agreed scope in **Target Network (CIDR)** and **Target Ports**. Select **Connect** and **Port scan only** to check the agreed TCP ports. For multiple segments, repeat the workflow and save a baseline for each segment.
2. Wait for the session to finish. In this mode, the CSV can include target IP addresses with an `Unknown` status. Count rows marked `Online` with an open port as devices observed by NetSentinel. Check the results against devices known to IT and record any observations that need verification.
3. Save the CSV with **Export CSV**. Open **Baseline**, select **Save Baseline**, and name the baseline using the site, segment, and date. Record the scan settings for the second visit.
4. Deliver the CSV and a one-page summary. Record how many minutes you spent running the inventory and how many you spent preparing the deliverables.

## Visit 2 · Review changes

1. Repeat the inventory from the same location on the network, using the same scope, ports, and scan mode. Record any changes in conditions before interpreting the results.
2. With the second visit's scan still current, open **Baseline** and select **Compare** next to the baseline from the first visit. Use the comparison to review port changes by IP address. Compare the `Online` rows in the two CSV files to identify IP addresses seen on only one visit. Confirm with IT whether the change reflects DHCP reassignment, device movement, a change in visibility, or a different device.
3. Confirm with the client which changes require action. Record an owner and due date for each action. Deliver the updated CSV with the summary and record the preparation time.

## Client summary

**Network inventory for [site] · [date]**

| Section | Details |
| --- | --- |
| Scope | [Network segments, ports, date, time window, and exclusions] |
| Observed devices | [Device count, known devices confirmed, and name of the attached CSV] |
| Coverage | [Expected devices still to verify, interruptions, or changes in scope] |
| Changes since the previous visit | [Observed change, evidence, and confirmation from IT. On the first visit, record the baseline date.] |
| Agreed actions | [Action, owner, and target date] |

## Pilot evaluation

Record whether a second operator from the client could install the app and repeat the workflow using this guide, how long each set of deliverables took to prepare, what action IT could take based on the report, and whether the client would pay for the next review. Include any unresolved differences between expected and observed devices.

Prioritize built-in reporting if manual preparation repeatedly takes up significant time. If serving more than one client requires separate scan histories, notes, and exports, prioritize local workspaces before expanding the pilot. If the client prefers to run the app in-house, use the second operator's experience to decide what to simplify first.
