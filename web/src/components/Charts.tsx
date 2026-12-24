import { useEffect, useRef } from 'react'
import * as echarts from 'echarts'
import { useTheme } from '../theme'

export interface LineSeries {
  name: string
  color: string
  points: [number, number][]
}

export interface LineChartProps {
  series: LineSeries[]
  height?: number | string
  valueFormat?: (v: number) => string
  /** 深色仪器面板模式（概览总线监视） */
  instrument?: boolean
}

interface Palette {
  axis: string
  splitLine: string
  axisLine: string
  tooltipBg: string
  tooltipBorder: string
  tooltipText: string
  legendText: string
}

const LIGHT: Palette = {
  axis: '#647074',
  splitLine: '#dfe3dc',
  axisLine: '#aab2ab',
  tooltipBg: '#13181a',
  tooltipBorder: '#13181a',
  tooltipText: '#edf0e8',
  legendText: '#4d585b',
}

const DARK: Palette = {
  axis: '#879799',
  splitLine: '#223032',
  axisLine: '#354649',
  tooltipBg: '#1c2629',
  tooltipBorder: '#3a4b4e',
  tooltipText: '#edf0e8',
  legendText: '#a7b4b4',
}

const INSTRUMENT: Palette = {
  axis: '#849394',
  splitLine: '#223032',
  axisLine: '#354649',
  tooltipBg: '#1c2629',
  tooltipBorder: '#3a4b4e',
  tooltipText: '#edf0e8',
  legendText: '#9ba8a8',
}

function buildOption(
  series: LineSeries[],
  valueFormat: (v: number) => string,
  palette: Palette,
  instrument: boolean,
): echarts.EChartsOption {
  return {
    animation: false,
    backgroundColor: 'transparent',
    textStyle: { color: palette.axis, fontFamily: '"Cascadia Mono", Consolas, monospace' },
    legend: {
      top: 0,
      left: 0,
      itemWidth: 14,
      itemHeight: 8,
      itemGap: 18,
      textStyle: { color: palette.legendText, fontSize: 12 },
      data: series.map((s) => s.name),
    },
    grid: { left: 16, right: 30, top: 34, bottom: 8, containLabel: true },
    tooltip: {
      trigger: 'axis',
      backgroundColor: palette.tooltipBg,
      borderColor: palette.tooltipBorder,
      textStyle: { color: palette.tooltipText, fontSize: 12 },
      valueFormatter: (value) => {
        const v = Array.isArray(value) ? value[value.length - 1] : value
        if (typeof v === 'number') return valueFormat(v)
        if (v === null || v === undefined) return '—'
        return String(v)
      },
    },
    xAxis: {
      type: 'time',
      axisLine: { lineStyle: { color: palette.axisLine } },
      axisLabel: { color: palette.axis, hideOverlap: true },
      splitLine: { show: false },
    },
    yAxis: {
      type: 'value',
      minInterval: 1,
      axisLine: { show: false },
      axisLabel: { formatter: valueFormat, color: palette.axis },
      splitLine: { lineStyle: { color: palette.splitLine } },
    },
    series: series.map((s) => ({
      name: s.name,
      type: 'line' as const,
      showSymbol: false,
      smooth: false,
      lineStyle: { color: s.color, width: instrument ? 2.5 : 2 },
      itemStyle: { color: s.color },
      areaStyle: instrument
        ? {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: `${s.color}55` },
              { offset: 1, color: `${s.color}00` },
            ]),
          }
        : undefined,
      data: s.points,
    })),
  }
}

export function LineChart({
  series,
  height = 240,
  valueFormat = String,
  instrument = false,
}: LineChartProps): JSX.Element {
  const containerRef = useRef<HTMLDivElement>(null)
  const chartRef = useRef<echarts.ECharts | null>(null)
  const { resolved } = useTheme()

  // 首次挂载时初始化 ECharts 实例，卸载时释放；实例跨渲染复用，避免重复 init。
  useEffect(() => {
    const el = containerRef.current
    if (!el) return

    const chart = echarts.getInstanceByDom(el) ?? echarts.init(el)
    chartRef.current = chart

    const observer = new ResizeObserver(() => {
      chart.resize()
    })
    observer.observe(el)

    return () => {
      observer.disconnect()
      chart.dispose()
      chartRef.current = null
    }
  }, [])

  // props 变化时仅更新 option，不重新创建实例；height 仅影响容器样式，由 ResizeObserver 触发 resize。
  useEffect(() => {
    const dark = resolved === 'dark'
    const palette = instrument ? (dark ? INSTRUMENT : LIGHT) : dark ? DARK : LIGHT
    chartRef.current?.setOption(buildOption(series, valueFormat, palette, instrument), {
      notMerge: true,
    })
  }, [series, valueFormat, instrument, resolved])

  return <div ref={containerRef} style={{ width: '100%', height }} />
}
