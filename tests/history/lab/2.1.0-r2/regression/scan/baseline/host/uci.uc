if (getenv('PG_HISTORY') != 'disconnected') die('Isolated historical fixture required');
export function cursor() { die('UCI only runs in the isolated guest'); };
