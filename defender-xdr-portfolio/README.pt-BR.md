# Investigação de ameaças em endpoints | Microsoft Defender XDR e KQL

Estudo de caso independente **DEMO-IR-001**, criado para demonstrar raciocínio de SOC/Blue Team com telemetria fictícia. Não representa um incidente real, uma avaliação oficial, nem uma investigação executada em tenant Microsoft Defender.

## Resumo
Um arquivo executável fictício é criado no diretório Downloads de uma estação. A telemetria registra sua execução, duas conexões de saída e uma alteração compatível com inicialização automática. A investigação correlaciona as quatro fontes por atributos verificáveis, distinguindo conexões de outras máquinas e PIDs reutilizados.

- **15 registros sintéticos** em quatro tabelas.
- **5 eventos relacionados** ao processo investigado.
- Dois controles negativos excluídos corretamente.
- Prioridade recomendada: alta; impacto real e comprometimento real não demonstrados.
- Ações de contenção e remediação são recomendações, não ações realizadas.

![Linha do tempo sintética](evidence/E06_timeline.png)

## Documentação
- [README em inglês](README.md)
- [Relatório técnico completo](report/Technical_Investigation_Report.md)
- [Relatório PDF](report/Technical_Investigation_Report.pdf)
- [Consultas KQL](queries/)
- [Evidências e verificações](evidence/)
- [Reprodução local](REPRODUCE.md)

A análise em Python foi executada localmente; as consultas KQL são modelos originais baseados na documentação pública, não foram testadas em um tenant Defender ativo. Os gráficos são visualizações dos CSVs e **não são screenshots do portal**. O material foi preparado com auxílio de IA e requer revisão do autor antes de publicação. Para demonstrar experiência prática real, reproduza o fluxo em um laboratório independente autorizado e documente somente as evidências desse ambiente.
