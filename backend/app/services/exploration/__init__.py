"""Exploration Layer — grafo de exploração do scan.

A espinha do scan passa a ser um grafo vivo (goals → intents → facts),
dirigido por um planner event-driven, convivendo com o pipeline P01–P22
durante a migração. Tudo que é mecânico (dedup, aceitação de goal,
classificação terminal, stall/loop/zombie) fica aqui em código
determinístico; o LLM só decide o próximo passo dentro das regras.
"""
