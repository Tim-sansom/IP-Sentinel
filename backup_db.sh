#!/bin/bash
# IP Sentinel Daily Database Backup

DATE=$(date +"%Y%m%d_%H%M%S")
BACKUP_DIR="/opt/ip-sentinel/backups"
DB_PATH="/opt/ip-sentinel/events.db"

# Copy the database with a timestamp
cp $DB_PATH $BACKUP_DIR/events_$DATE.db

# Keep only the last 7 days of backups to save disk space
find $BACKUP_DIR -type f -name "*.db" -mtime +7 -delete

echo "Backup completed successfully: events_$DATE.db"
