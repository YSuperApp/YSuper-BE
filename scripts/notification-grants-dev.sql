-- REVIEW ONLY: apply after G5 PASS, exact additive migration and explicit DEV role grant approval.
BEGIN;
GRANT SELECT ON public."NotificationInbox", public."NotificationPreferences" TO ysuper_runtime;
GRANT INSERT ("EventId","UserId","EventType","OccurredSecond","ReceivedAt","Visible") ON public."NotificationInbox" TO ysuper_runtime;
GRANT UPDATE ("ReadAt") ON public."NotificationInbox" TO ysuper_runtime;
GRANT INSERT ("UserId","TripUpdatesEnabled"), UPDATE ("TripUpdatesEnabled") ON public."NotificationPreferences" TO ysuper_runtime;
COMMIT;
