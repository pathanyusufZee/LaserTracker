LASER SHOP TRACKER - setup (one time, about 5 minutes)

1. Install Python 3 on the shop PC (python.org/downloads). On the first screen tick "Add python.exe to PATH".
2. Keep this whole folder on that PC (e.g. C:\LaserTracker).
3. Double-click start.bat. A black window opens and shows two addresses. Leave it open.
4. On the PC open  http://localhost:3000. On phones/tablets/other PCs on the same Wi-Fi open the second address shown (looks like http://192.168.1.20:3000).
5. First visit: create the admin ID and password. Then use "Staff logins" to add your staff.

BACKUPS: your data is in the "data" folder (laser.db plus the "files" folder of drawings). A copy of the database is saved automatically every day in "backups". Admin also has a "Download backup" button. Copy the whole folder to a USB drive now and then.

STARTING AUTOMATICALLY: press Win+R, type shell:startup, and put a shortcut to start.bat there. Give the PC a fixed IP in your router so the address never changes.

To use another port: set PORT=8080 before running.
