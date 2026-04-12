// components/NetworkGraph.jsx — D3 force-directed threat attribution graph
import React, { useEffect, useRef, useCallback } from 'react';
import * as d3 from 'd3';
import { RISK_COLORS } from '../utils/helpers';

const NODE_RADIUS = { CRITICAL: 9, HIGH: 7, MEDIUM: 5, LOW: 4 };

export default function NetworkGraph({ graphData }) {
  const svgRef = useRef(null);
  const simRef = useRef(null);

  const draw = useCallback(() => {
    if (!svgRef.current) return;
    const { nodes, edges } = graphData;
    if (!nodes.length) return;

    const container = svgRef.current.parentElement;
    const W = container.clientWidth || 500;
    const H = container.clientHeight || 400;

    // Clear previous
    d3.select(svgRef.current).selectAll('*').remove();

    const svg = d3.select(svgRef.current)
      .attr('width', W)
      .attr('height', H);

    // Defs — glow filters
    const defs = svg.append('defs');
    ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].forEach(tier => {
      const filter = defs.append('filter').attr('id', `glow-${tier}`);
      filter.append('feGaussianBlur').attr('stdDeviation', '3').attr('result', 'coloredBlur');
      const merge = filter.append('feMerge');
      merge.append('feMergeNode').attr('in', 'coloredBlur');
      merge.append('feMergeNode').attr('in', 'SourceGraphic');
    });

    // Background
    svg.append('rect').attr('width', W).attr('height', H).attr('fill', 'transparent');

    const g = svg.append('g');

    // Zoom
    svg.call(d3.zoom()
      .scaleExtent([0.3, 4])
      .on('zoom', e => g.attr('transform', e.transform))
    );

    const categories = ['credentials', 'ransomware', 'zero_day', 'fraud', 'pii', 'ddos', 'insider', 'benign'];
    const radiusMap = { 'CRITICAL': 30, 'HIGH': 90, 'MEDIUM': 150, 'LOW': 210 };
    
    // Assign specific (x,y) anchors based on Category (angle) and Risk (radius)
    const getTargetPos = (d) => {
        const catIdx = categories.indexOf(d.category?.toLowerCase() || 'benign');
        const angle = ((catIdx === -1 ? 0 : catIdx) / categories.length) * 2 * Math.PI;
        const radius = radiusMap[d.risk_tier] || 250;
        return {
            x: W / 2 + Math.cos(angle) * radius,
            y: H / 2 + Math.sin(angle) * radius
        };
    };

    // Simulation
    const simulation = d3.forceSimulation(nodes)
      .force('link', d3.forceLink(edges)
        .id(d => d.id)
        .distance(40)
        .strength(0.5))
      .force('charge', d3.forceManyBody().strength(-80))
      .force('x', d3.forceX(d => getTargetPos(d).x).strength(0.2))
      .force('y', d3.forceY(d => getTargetPos(d).y).strength(0.2))
      .force('collision', d3.forceCollide(d => (NODE_RADIUS[d.risk_tier] || 5) + 6).iterations(3));

    simRef.current = simulation;

    // Edges
    const link = g.append('g').selectAll('line')
      .data(edges)
      .enter().append('line')
      .attr('stroke', d => d.type === 'LINKED_CAMPAIGN' ? '#ff6600' : 'rgba(255,215,0,0.25)')
      .attr('stroke-width', d => d.type === 'LINKED_CAMPAIGN' ? 2 : 1)
      .attr('stroke-dasharray', d => d.type === 'SHARES_INDICATOR' ? '3,3' : null);

    // Nodes
    const node = g.append('g').selectAll('circle')
      .data(nodes)
      .enter().append('circle')
      .attr('r', d => NODE_RADIUS[d.risk_tier] || 5)
      .attr('fill', d => RISK_COLORS[d.risk_tier] || '#888')
      .attr('filter', d => `url(#glow-${d.risk_tier || 'LOW'})`)
      .attr('cursor', 'pointer')
      .call(
        d3.drag()
          .on('start', (e, d) => {
            if (!e.active) simulation.alphaTarget(0.3).restart();
            d.fx = d.x; d.fy = d.y;
          })
          .on('drag', (e, d) => { d.fx = e.x; d.fy = e.y; })
          .on('end', (e, d) => {
            if (!e.active) simulation.alphaTarget(0);
            d.fx = null; d.fy = null;
          })
      );

    // Tooltip
    const tooltip = d3.select('body').append('div')
      .attr('class', 'graph-tooltip')
      .style('position', 'absolute')
      .style('background', '#0d0d0d')
      .style('border', '1px solid #ffd700')
      .style('color', '#ffd700')
      .style('padding', '6px 10px')
      .style('font-size', '11px')
      .style('font-family', 'monospace')
      .style('pointer-events', 'none')
      .style('opacity', 0)
      .style('z-index', 9999);

    node.on('mouseover', (e, d) => {
      // Find connected nodes
      const connected = new Set();
      connected.add(d.id);
      edges.forEach(edge => {
        if (edge.source.id === d.id || edge.source === d) connected.add(edge.target.id || edge.target.id);
        if (edge.target.id === d.id || edge.target === d) connected.add(edge.source.id || edge.source.id);
      });

      // Highlight subgraph
      node.style('opacity', n => connected.has(n.id) ? 1 : 0.1);
      link.style('opacity', l => (l.source.id === d.id || l.target.id === d.id || l.source === d || l.target === d) ? 1 : 0.05)
          .attr('stroke', l => (l.source.id === d.id || l.target.id === d.id || l.source === d || l.target === d) ? '#fff' : l.type === 'LINKED_CAMPAIGN' ? '#ff6600' : 'rgba(255,215,0,0.25)');

      tooltip.transition().duration(150).style('opacity', 1);
      tooltip.html(`<b>${d.category?.toUpperCase() || 'UNKNOWN'}</b><br/>
        Risk: <span style="color:${RISK_COLORS[d.risk_tier]}">${d.risk_tier}</span><br/>
        Actor: ${d.actor || '?'}<br/>
        ID: ${d.id}`)
        .style('left', (e.pageX + 12) + 'px')
        .style('top', (e.pageY - 10) + 'px');
    }).on('mousemove', e => {
      tooltip.style('left', (e.pageX + 12) + 'px').style('top', (e.pageY - 10) + 'px');
    }).on('mouseout', () => {
      node.style('opacity', 1);
      link.style('opacity', 1)
          .attr('stroke', l => l.type === 'LINKED_CAMPAIGN' ? '#ff6600' : 'rgba(255,215,0,0.25)');
      tooltip.transition().duration(200).style('opacity', 0);
    });

    // Labels for high-risk nodes
    const label = g.append('g').selectAll('text')
      .data(nodes.filter(d => d.risk_tier === 'CRITICAL'))
      .enter().append('text')
      .attr('font-size', '8px')
      .attr('fill', '#ff2222')
      .attr('text-anchor', 'middle')
      .attr('dy', -12)
      .style('font-family', 'monospace')
      .text(d => d.category?.slice(0, 4).toUpperCase() || '');

    simulation.on('tick', () => {
      link
        .attr('x1', d => d.source.x).attr('y1', d => d.source.y)
        .attr('x2', d => d.target.x).attr('y2', d => d.target.y);
      node.attr('cx', d => d.x).attr('cy', d => d.y);
      label.attr('x', d => d.x).attr('y', d => d.y);
    });

    return () => {
      tooltip.remove();
      simulation.stop();
    };
  }, [graphData]);

  useEffect(() => {
    const cleanup = draw();
    return cleanup;
  }, [draw]);

  // Resize observer
  useEffect(() => {
    const obs = new ResizeObserver(() => draw());
    if (svgRef.current?.parentElement) obs.observe(svgRef.current.parentElement);
    return () => obs.disconnect();
  }, [draw]);

  const nodeCount = graphData.nodes.length;
  const edgeCount = graphData.edges.length;
  const campaignLinks = graphData.edges.filter(e => e.type === 'LINKED_CAMPAIGN').length;

  return (
    <div className="panel graph-panel">
      <div className="panel-header">
        <span className="panel-title">🕸 THE NETWORK</span>
        <div className="graph-stats">
          <span>{nodeCount} nodes</span>
          <span>{edgeCount} links</span>
          {campaignLinks > 0 && <span className="campaign-link">⚡ {campaignLinks} campaigns</span>}
        </div>
      </div>
      <div className="graph-legend">
        {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(t => (
          <span key={t} style={{ color: RISK_COLORS[t] }}>
            ● {t}
          </span>
        ))}
        <span style={{ color: 'rgba(255,215,0,0.5)' }}>-- shared indicator</span>
        <span style={{ color: '#ff6600' }}>— linked campaign</span>
      </div>
      <div className="graph-container">
        {nodeCount === 0 ? (
          <div className="graph-empty">
            <div style={{ fontSize: 36 }}>🕸</div>
            <div>Network initializing...</div>
            <div style={{ fontSize: 11, marginTop: 4, opacity: 0.5 }}>Start simulation to build attribution graph</div>
          </div>
        ) : (
          <svg ref={svgRef} style={{ width: '100%', height: '100%' }} />
        )}
      </div>
    </div>
  );
}
