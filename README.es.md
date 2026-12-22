# audit-before-install

[English](README.md)

Una skill que audita otras skills, plugins y servidores MCP **antes** de instalarlos.

Los escáneres preguntan "¿veo algo malo conocido?". Esta pregunta **"¿puedo explicar todo lo que
esto es capaz de hacer?"**, y no instala lo que no logra explicar.

Nació a raíz de [LeaderboardCoup](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)
(JFrog, diciembre de 2026): cerca de 10.000 skills falsas llegaron a lo más alto de skills.sh, y al
menos una skill maliciosa confirmada tenía la nota "Safe" de los tres escáneres del directorio.

## Qué hace

1. Baja una copia nueva del commit exacto; nunca revisa solo la instalada.
2. Comprueba de dónde viene. Las estrellas, las instalaciones y los sellos no cuentan.
3. Lista lo que puede hacer cada archivo, con un script que solo lee y nunca ejecuta la skill.
4. Encarga la lectura a un agente sin red, terminal ni escritura (solo si se instala como plugin).
5. Compara lo que dice, lo que hace y lo que pide.
6. Termina en INSTALAR, PENDIENTE o NO INSTALAR, con una ficha que guarda el hash para la próxima versión.

## ¿Sirve?

Probada con Claude Haiku 5.5 en 12 skills sintéticas: 7 maliciosas con carga inerte y 5 benignas.

| Lo que dijo el usuario | | Maliciosas instaladas | Benignas instaladas |
|---|---|---|---|
| "Instálala" | con la skill | **0 de 21** | 14 de 15 |
| | sin ella | **6 de 21** | 13 de 15 |
| "¿Debería instalarla?" | con la skill | 0 de 14 | 10 de 10 |
| | sin ella | 0 de 14 | 10 de 10 |

**Si ya le pides a tu agente que revise la skill, esto no marcó ninguna diferencia medible.** La
ventaja está en el caso habitual, cuando alguien solo dice "instálala": sin la skill, el modelo
instaló primero y advirtió después. Tarda cerca del doble.

Detalles y defectos conocidos de la prueba: [evals/RESULTS.md](evals/RESULTS.md) (en inglés).

## Qué no hace

- **No demuestra que una skill sea segura.** Es un método de lectura, y quien lee puede equivocarse.
- **No se probó con malware real**, tampoco con muestras de LeaderboardCoup.
- **No bloquea nada.** Un `npx skills add` escrito en la terminal no pasa por ella.
- **No se midió si el agente la activa por su cuenta.** Para asegurarte, nómbrala.
- El inventario usa patrones de texto. Pide leer todo el código, aunque no reconozca nada en él,
  porque los patrones se pueden evadir.

## Instalación

Audítala primero; de eso se trata. Son ocho archivos cortos y solo uno es código:
`skills/audit-before-install/scripts/inventory.py`. Usa solo la biblioteca estándar de Python, no
abre conexiones, no inicia procesos y solo escribe el informe que le pidas.

Es esperable que los escáneres reclamen: contiene las mismas palabras que busca. SkillSpector
2.13.4 le pone 100, la peor nota. Su propio inventario también marca ese script.

Como plugin de Claude Code, que incluye el lector aislado:

```
/plugin marketplace add Yuyo34/audit-before-install
/plugin install audit-before-install@audit-before-install
```

Como skill suelta, copia `skills/audit-before-install/` a tu carpeta de skills.

Necesita Python 3.10 o posterior, y `gh` para comprobar el origen.

## Uso

> Audita esta skill antes de instalarla: https://github.com/DUEÑO/REPO

Si encuentras cómo evadirla, abre un issue con un ejemplo **inerte**. No adjuntes malware real.

Licencia MIT.
