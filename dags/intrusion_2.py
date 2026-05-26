from airflow.sdk import DAG
from airflow import Dataset
from airflow.providers.http.operators.http import HttpOperator
from airflow.providers.standard.operators.python import PythonOperator
from airflow.providers.common.sql.operators.sql import SQLExecuteQueryOperator
from airflow.providers.postgres.hooks.postgres import PostgresHook
import pandas as pd
from io import StringIO
import datetime

# Déclaration des Datasets pour piloter le déclenchement (Data-aware scheduling)
log_dataset = Dataset("file://public_network_logs")
pays_dataset = Dataset("file://dbip_country")

def load_logs_to_db(task_instance):
    data = task_instance.xcom_pull(key='return_value', task_ids='extract_pub_log')
    if not data: return
    text_data = data if isinstance(data, str) else '\n'.join(data)
    df = pd.read_csv(StringIO(text_data))
    df_filtered = df[['Source_IP', 'Destination_IP', 'Port', 'Request_Type', 'Payload_Size', 'User_Agent', 'Status', 'Intrusion']]
    
    hook = PostgresHook(postgres_conn_id='postgres_intrusion')
    df_filtered.to_sql('staging_logs', hook.get_sqlalchemy_engine(), if_exists='replace', index=False)

def load_pays_to_db(task_instance):
    data = task_instance.xcom_pull(key='return_value', task_ids='extract_dbip')
    if not data: return
    text_data = data if isinstance(data, str) else '\n'.join(data)
    df = pd.read_csv(StringIO(text_data), names=['ip_start_range', 'ip_end_range', 'country_code'])
    df_filtered = df[df['ip_start_range'].str.match(r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}')]
    
    hook = PostgresHook(postgres_conn_id='postgres_intrusion')
    df_filtered.to_sql('staging_pays', hook.get_sqlalchemy_engine(), if_exists='replace', index=False)

# 1. DAG pour le traitement des logs
with DAG(dag_id='dag_intrusion_log', schedule=datetime.timedelta(days=1), start_date=datetime.datetime(2026, 1, 1), catchup=False) as dag_log:
    extract_pub_log = HttpOperator(
        task_id='extract_pub_log',
        method='GET',
        endpoint='public_network_logs.csv',
        http_conn_id='httpdata_nginx_intrusion'
    )
    process_and_load_log = PythonOperator(
        task_id='process_and_load_log',
        python_callable=load_logs_to_db,
        outlets=[log_dataset] # Indique qu'il met à jour ce Dataset
    )
    extract_pub_log >> process_and_load_log

# 2. DAG pour le traitement du référentiel des pays, déclenché via le log_dataset
with DAG(dag_id='dag_intrusion_pays', schedule=[log_dataset], start_date=datetime.datetime(2026, 1, 1), catchup=False) as dag_pays:
    extract_dbip = HttpOperator(
        task_id='extract_dbip',
        method='GET',
        endpoint='dbip-country-lite-2026-01.csv',
        http_conn_id='httpdata_nginx_intrusion'
    )
    process_and_load_pays = PythonOperator(
        task_id='process_and_load_pays',
        python_callable=load_pays_to_db,
        outlets=[pays_dataset] # Indique qu'il met à jour ce Dataset
    )
    extract_dbip >> process_and_load_pays

# 3. DAG pour le match en base (optimisation SQL)
with DAG(dag_id='dag_intrusion_db', schedule=[pays_dataset], start_date=datetime.datetime(2026, 1, 1), catchup=False) as dag_db:
    match_ip_country = SQLExecuteQueryOperator(
        task_id='match_ip_country',
        conn_id='postgres_intrusion',
        sql="""
            DROP TABLE IF EXISTS final_intrusion_logs;
            CREATE TABLE final_intrusion_logs AS
            SELECT l.*, p.country_code 
            FROM staging_logs l
            LEFT JOIN staging_pays p 
            ON l."Source_IP" >= p.ip_start_range AND l."Source_IP" <= p.ip_end_range;
        """
    )