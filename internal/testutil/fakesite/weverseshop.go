package fakesite

import (
	"fmt"
	"html"
	"net/http"
	"strings"
)

// This file models the Weverse Shop stock surface as a read-only,
// alert-only fixture (spike lesson #14: the real endpoint shape is an
// unverified hypothesis, so nothing here claims to match it). There is
// no purchase or reserve path: non-GET requests are 405, and JP fault
// modes do not affect these endpoints.

// ShopItem is one stock observation from the fake shop.
type ShopItem struct {
	SKU     string `json:"sku"`
	Name    string `json:"name"`
	InStock bool   `json:"in_stock"`
	Stock   int    `json:"stock"`
}

func defaultShopItems() []ShopItem {
	return []ShopItem{
		{SKU: "fake-item-1", Name: "Fake Item One", InStock: true, Stock: 3},
		{SKU: "fake-item-2", Name: "Fake Item Two", InStock: false, Stock: 0},
	}
}

// SetShopStock replaces the shop stock fixture served by the stock
// endpoints.
func (s *Server) SetShopStock(items []ShopItem) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shopItems = append([]ShopItem(nil), items...)
}

func (s *Server) shopStock() []ShopItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ShopItem(nil), s.shopItems...)
}

// handleShopStock serves the structured stock list. Public and
// read-only: no session cookie is required and nothing can be bought.
func (s *Server) handleShopStock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	items := s.shopStock()
	if items == nil {
		items = []ShopItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// handleShopStockPage serves the stock page: one .item element per
// item with data-sku / data-in-stock / data-stock attributes under a
// data-loaded="true" marker.
func (s *Server) handleShopStockPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html><head><title>shop stock</title></head><body>\n")
	b.WriteString("<main data-loaded=\"true\">\n<h1>shop stock</h1>\n")
	for _, item := range s.shopStock() {
		fmt.Fprintf(&b, "<div class=\"item\" data-sku=\"%s\" data-in-stock=\"%t\" data-stock=\"%d\">%s</div>\n",
			html.EscapeString(item.SKU), item.InStock, item.Stock, html.EscapeString(item.Name))
	}
	b.WriteString("</main>\n</body></html>\n")
	writeHTML(w, http.StatusOK, b.String())
}
