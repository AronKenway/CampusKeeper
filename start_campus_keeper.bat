@echo off
cd /d D:\campus_keeper
if exist "D:\campus_keeper\CampusKeeperClientPortable\CampusKeeper.exe" (
    start "" "D:\campus_keeper\CampusKeeperClientPortable\CampusKeeper.exe"
) else (
    start "" D:\Anaconda\envs\campuslogin\pythonw.exe D:\campus_keeper\campus_keeper_app.py
)
exit
