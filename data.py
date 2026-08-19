# data.py

USERS = {
    "student01": {
        "username": "student01",
        "role": "user"
    },
    "student02": {
        "username": "student02",
        "role": "user"
    },
    "admin01": {
        "username": "admin01",
        "role": "admin"
    }
}


EXAMS = [
    {
        "id": 1,
        "name": "Python Basic",
        "locked": False
    },
    {
        "id": 2,
        "name": "FastAPI",
        "locked": False
    }
]


RESULTS = [
    {
        "id": 1,
        "username": "student01",
        "exam": "Python Basic",
        "score": 8.5
    },
    {
        "id": 2,
        "username": "student02",
        "exam": "Python Basic",
        "score": 7.0
    },
    {
        "id": 3,
        "username": "student01",
        "exam": "FastAPI",
        "score": 9.0
    }
]