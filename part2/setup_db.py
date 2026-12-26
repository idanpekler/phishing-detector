from history import connect

with open("schema.sql") as file:
    schema = file.read()

with connect() as db:
    db.execute(schema)
