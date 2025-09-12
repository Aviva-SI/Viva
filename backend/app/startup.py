from .db import Base, engine
from . import models
from .models.kg import (
    Vuln, TTP, Mitigation, TestTemplate, FeedSource, 
    AttackPath, MitigationChange, AuditEvent
)


def init_db():
    Base.metadata.create_all(bind=engine)

